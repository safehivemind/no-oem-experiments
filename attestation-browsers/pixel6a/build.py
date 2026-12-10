#!/usr/bin/env python3
"""Regenerate the Pixel 6a page (index.html, decoded/, sources/*.html) from the files in this directory.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR
"""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402
import decode  # noqa: E402
import lib  # noqa: E402

F = check.FILES
FIG = 'figures/attestation-schematics/'
TEX = 'reference-scaffold-2026-09-22/exposition-pixel.tex'
LABEL = 'fig:pixel-attestation-paths'
PANELS = ('pixel-key-attestation', 'pixel-play-integrity')


def composite(svgs):
    """Place the two unchanged panel SVG bodies side by side, as the paper's two .49\\linewidth graphics."""
    bodies = []
    for x, text in zip((0, 258), svgs):
        m = re.search(r'<svg [^>]*viewBox="0 0 248 110"[^>]*>(.*)</svg>\s*$', text, re.S)
        bodies.append(f'<svg x="{x}" y="0" width="248" height="110" viewBox="0 0 248 110">{m.group(1)}</svg>')
    return ('<?xml version="1.0" encoding="utf-8" standalone="no"?>\n<svg xmlns:xlink="http://www.w3.org/1999/xlink" '
            'xmlns="http://www.w3.org/2000/svg" version="1.1" width="506pt" height="110pt" viewBox="0 0 506 110">\n'
            '<rect width="506" height="110" fill="#fff"/>\n' + '\n'.join(bodies) + '\n</svg>\n')


def resolve_figure(paper, out):
    caption = lib.tex_caption((paper / TEX).read_text(), LABEL).replace('\\texttt{PLAY\\_RECOGNIZED}', 'PLAY_RECOGNIZED')
    if '\\' in caption:
        raise ValueError('Unhandled TeX in caption: ' + caption)
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'pixel-attestation-paths.svg').write_text(composite([(paper / FIG / f'{n}.svg').read_text() for n in PANELS]))
    return {'number': number, 'label': LABEL, 'title': 'Two Pixel-accessible interfaces', 'caption': caption,
            'correspondence': ('Left panel, “Pixel 6a · Android Key Attestation” (outlined), is the path shown on this page: the '
                               'certificate chain below is its “Evidence”, Google’s root its endorsement, and verifiedBootHash the '
                               'OS-image measurement. The right panel, Play Integrity, is documentary only; no verdict was captured. '
                               'The two unchanged panel SVGs are placed side by side as the paper does.'),
            'highlight': {'x': 0.5, 'y': 1, 'w': 49, 'h': 98}, 'src': 'figure/pixel-attestation-paths.svg',
            'manuscript': (f'Manuscript source: paper/{TEX} and paper/{FIG}{{{",".join(PANELS)}}}.svg, label {LABEL}; numbered from '
                           f'paper/{lib.AUX} (page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def chain_object():
    pems = decode.pem_ders((HERE / F['chain']).read_text())
    texts = []
    for d in pems:
        pem = b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(d) + b'-----END CERTIFICATE-----\n'
        texts.append(subprocess.run(['openssl', 'x509', '-text', '-noout', '-certopt', 'ext_dump'], input=pem,
                                    capture_output=True, check=True).stdout.decode())
    ext = decode.leaf_extension(pems[0])
    kd = decode.keydesc_tree(ext, decode.ext_node_path(0))
    keydesc = '\n'.join(decode.diag_text({'p': '', 'o': 'SEQUENCE {', 'e': '}', 'c': kd})) + '\n'
    rel = 'decoded/certificate-chain.txt'
    (HERE / rel).write_text('\f\n'.join(texts + [keydesc]))
    names = [re.search(r'^        Subject: (.*)$', t, re.M).group(1) for t in texts]
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    return decode.chain_tree(texts, names, ext), lib.decoder(
        HERE, rel, f'openssl x509 -text -certopt ext_dump ({version}) + KeyDescription · repository decoder decode.py',
        'openssl x509 -in <cert> -text -noout -certopt ext_dump; decode.keydesc_tree(extnValue)',
        note=('Certificate fields nest the unchanged openssl lines by indentation. openssl prints the attestation extension '
              'as a hex dump; the tree shows it decoded in ASN.1 value notation with the schema names from '
              'source.android.com (version 300). Both are in the decoder output file.'))


def text_object(tree, rel, name, command):
    (HERE / rel).write_text('\n'.join(decode.diag_text(tree)) + '\n')
    return lib.decoder(HERE, rel, name, command)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)
    raw = lambda label, key: lib.raw(HERE, F[key], label)

    trees, decoders = {}, {}
    trees['chain'], decoders['chain'] = chain_object()
    avb = check.avbtool_text(HERE)
    (HERE / 'decoded/vbmeta-v4.avbtool.txt').write_text(avb)
    trees['vbmeta'] = check.vbmeta_tree(avb)
    decoders['vbmeta'] = lib.decoder(HERE, 'decoded/vbmeta-v4.avbtool.txt', 'AOSP avbtool 1.3.0 (unchanged): info_image, then calculate_vbmeta_digest',
                                     f'python3 {F["avbtool"]} info_image --image {F["vbmeta"]}; ... calculate_vbmeta_digest --hash_algorithm sha256',
                                     note='Tree view nests the unchanged avbtool lines by indentation; repeated labels get #n in their path.')
    trees['owner'] = decode.pkmd_tree((HERE / F['pkmd']).read_bytes(), 'avb_pkmd.bin')
    decoders['owner'] = text_object(trees['owner'], 'decoded/avb_pkmd.txt',
                                    'AVB public key blob · repository decoder decode.py (layout per avbtool)', 'decode.pkmd_tree(bytes)')
    trees['capture'] = decode.json_tree(json.loads((HERE / F['attestation']).read_text()))
    decoders['capture'] = text_object(trees['capture'], 'decoded/attestation.json.txt', 'JSON as written by the supervisor app · tree view by decode.py',
                                      f'decode.json_tree(json.load(open("{F["attestation"]}")))')
    trees['allowlist'] = decode.allowlist_tree((HERE / F['ota_readme']).read_text(), (HERE / F['excerpt']).read_text())
    decoders['allowlist'] = text_object(trees['allowlist'], 'decoded/allowlist-record.txt',
                                        'Repository record · decode.allowlist_tree over two pinned text records',
                                        f'decode.allowlist_tree({F["ota_readme"]}, {F["excerpt"]})')
    raws = {'chain': [raw('chain.pem', 'chain')], 'vbmeta': [raw('vbmeta-v4.img', 'vbmeta')], 'owner': [raw('avb_pkmd.bin', 'pkmd')],
            'capture': [raw('attestation.json', 'attestation'), raw('head.signed', 'head_signed'), raw('head.sig', 'head_sig'),
                        raw('transcript.json', 'transcript')],
            'allowlist': [raw('OTA evidence README', 'ota_readme'), raw('Session-log excerpt', 'excerpt')]}
    notes = lib.annotations(HERE, records)

    X = decode.ext_node_path(0)
    objects = [
        dict(id='chain', title='Android Key Attestation certificate chain',
             subtitle='StrongBox node key of com.edgetee.supervisor · captured 2026-09-03 19:23 UTC, Pixel 6a on the owner-signed v4 image',
             intro=('Four certificates, leaf first, as the supervisor app exported them. The leaf’s extension 1.3.6.1.4.1.11129.2.1.17 '
                    'is the evidence: Titan M2 (StrongBox) signed it when the key was generated during the capture. '
                    'softwareEnforced is filled in by Android; hardwareEnforced, including rootOfTrust, comes from the secure hardware '
                    'and the bootloader. Select a line to see its annotation.')),
        dict(id='vbmeta', title='Owner-signed vbmeta image (v4)',
             subtitle='Reference input for verifiedBootHash · extracted from edgetee-ota-v4.zip on 2026-08-31',
             intro=('The top-level AVB metadata of the image the phone booted. Its SHA-256 over the header, authentication and '
                    'auxiliary blocks (6208 bytes; the rest of the 8192-byte file is zero padding) is the VBMeta digest. Its '
                    'descriptors hold the digests of boot, system and the other partitions, which were not retained.')),
        dict(id='owner', title='Owner AVB public key',
             subtitle='The root of trust the owner installed before relocking · SHA-256 of this file is verifiedBootKey',
             intro=('The public half of the owner’s AVB signing key in AVB’s own format. The same bytes are embedded in the vbmeta '
                    'image above. The private key stays on the owner’s build machine and is not included here.')),
        dict(id='allowlist', title='On-chain allowlist record',
             subtitle='AndroidKeyAttestationVerifier on Base Sepolia · recorded values, no chain read here',
             intro=('The owner authorized the v4 digest on-chain before installing it, and a read-back seven minutes after the '
                    'capture returned true. This is a record of those two operations, quoted from the repository’s OTA '
                    'evidence note and the session log; the transaction receipt itself was not retained.')),
        dict(id='capture', title='Signed capture head',
             subtitle='attestation.json · the node key’s signature over a verifier-chosen challenge',
             intro=('The certificate’s own challenge is a constant, so the certificate is not fresh. Freshness comes from this '
                    'signature: the node key signed the capture-transcript head together with a challenge generated on the '
                    'verifier’s laptop 38 seconds before the capture started. The transcript is linked above; README.md describes it.')),
    ]
    select = {'chain': X + '/hardwareEnforced/rootOfTrust/verifiedBootHash', 'vbmeta': '/calculate_vbmeta_digest', 'owner': '/sha256',
              'capture': '/challenge', 'allowlist': '/queried_digest'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / Google Pixel 6a',
        'title': 'Pixel 6a key attestation · annotated decode',
        'lead': ('Titan M2 signed this certificate on our Pixel 6a while it ran an OS image we built, signed with our own AVB key, '
                 'and relocked. Four authorities meet in it: Google’s chain endorses the StrongBox key; the owner’s AVB key decides '
                 'what may boot; the image digest can be recomputed from the vbmeta we built; and an owner-controlled allowlist '
                 'decides which digests are accepted. The application is identified only by package name and signer.'),
        'figure': fig,
        'scope': [{'label': 'OS image, not the APK',
                   'text': ('verifiedBootHash names the booted OS image. The supervisor APK counts only because it was built into '
                            '/system, whose hashtree root sits in the vbmeta. attestationApplicationId names a package and its signing '
                            'certificate, not APK bytes.')}],
        'related': [{'label': 'Pixel loader companion', 'path': '../pixel-loader/index.html',
                     'text': 'A sideloaded-loader run and a later measured-supervisor run on a Pixel 6a.'}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Google · StrongBox key endorsement',
             'text': 'Leaf ← StrongBox attestation key ← StrongBox intermediate ← Google root (published key). Checked offline; the chain has the factory-provisioned shape, not RKP.'},
            {'authority': 'application', 'label': 'Owner · AVB key and allowlist',
             'text': 'verifiedBootKey = SHA-256 of the owner’s AVB public key. Separately, the owner’s contract allowlists boot digests; it records authorized digests but does not verify the chain.'},
            {'authority': 'reconstructed', 'label': 'Verifier · image digest recomputation',
             'text': 'verifiedBootHash = SHA-256 of the v4 vbmeta struct, recomputed from the retained vbmeta.img. The partition images it names were not retained.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes. Only Google’s chain shows the leaf key lives in StrongBox and that rootOfTrust came from Titan M2. Google does not sign or see the owner’s image.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Not for this path. The roots and the status list are public; the chain came from the phone. Installing an owner key needs an unlockable (non-carrier) Pixel, unlock, flash, relock.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes. check.py --crypto verifies the chain against the published root key, recomputes the vbmeta digest and owner-key hash, and checks the capture signature, offline.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No Google service is called. Contrast Play Integrity (right panel), where the backend must ask Google Play to decode the token.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'The Base Sepolia AndroidKeyAttestationVerifier (0x78c8c36E, source 2b176f2) stubs chain and challenge verification and reads verifiedBootHash from caller-supplied parsed fields; it records which digests are authorized. Its allowlist was read, not executed, for this page. The paper’s Sepolia testnet run used a different adapter, not this one: its deployed bytecode and pinned Google root are in data/pixel/runtime-v4/, and its Solidity sources are in contracts/pixel/. This page does not execute either.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'This factory-shaped chain runs to 2030 and has no RKP renewal. The embedded root certificate expired 2026-05-24; Google republished the same root key with validity to 2042. Revocation needs Google’s status list, not fetched.'}],
        'commands': ('cd attestation-browsers/pixel6a\n'
                     'python3 check.py            # page consistency, re-decoding, avbtool re-run (stdlib)\n'
                     'python3 check.py --crypto   # chain, verify.py, AVB key and digest, capture signature, negative controls (cryptography, openssl)'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Capture transcript (frames withheld)', 'path': F['transcript']},
                  {'label': 'Unchanged research-repo verifier (verify.py)', 'path': F['verify']},
                  {'label': 'AOSP avbtool.py (unchanged)', 'path': F['avbtool']},
                  {'label': 'Google attestation roots (roots.json)', 'path': F['roots']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"chain.pem SHA-256 {lib.sha256((HERE / F['chain']).read_bytes())} · vbmeta-v4.img SHA-256 {lib.sha256((HERE / F['vbmeta']).read_bytes())}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
