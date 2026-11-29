#!/usr/bin/env python3
"""Regenerate the SiMG301 finality-receipt page (index.html, decoded/, sources/*.html) from the files in this directory.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR
"""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402  (loads ../silabs-simg301/decode.py as simg301_decode)
import decode  # noqa: E402
import lib  # noqa: E402

F = check.FILES
LABEL = 'fig:attestation-schematics-mcu'
FIG = 'figures/attestation-schematics/'


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'microcontrollers.svg').write_bytes((paper / FIG / 'microcontrollers.svg').read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'Four microcontroller interfaces',
            'caption': lib.tex_caption((paper / FIG / 'diagrams.tex').read_text(), LABEL),
            'correspondence': ('No paper figure shows the finality receipt; this gap is recorded. The outlined SiMG301 panel shows only '
                               'the attestation path the receipt reuses: the Secure Engine signs a PSA token (“Evidence”) that '
                               'reports the application hash, under a Silicon Labs-endorsed key. The checkpoint, the Ethereum '
                               'finality proofs, and the receipt hash in the nonce do not appear in any figure.'),
            'highlight': {'x': 1, 'y': 1, 'w': 47.5, 'h': 45}, 'src': 'figure/microcontrollers.svg',
            'manuscript': (f'Manuscript source: paper/{FIG}diagrams.tex, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


DECODERS = {
    'receipt': ('chip-final-v1 layout · repository decoder decode.py (offsets from fw/app_process.c)', 'decode.receipt_tree(bytes.fromhex(receipt.json["receipt_hex"]))'),
    'iat': ('CBOR diagnostic notation · native SiMG301 repository decoder (../silabs-simg301/decode.py), not a Silicon Labs tool', 'decode.token_tree(bytes.fromhex(receipt.json["token_hex"]))'),
    'update': ('JSON as retained · repository decoder decode.py', f'decode.json_tree(open("{F["update"]}").read(), ...)'),
    'checkpoint': ('JSON as retained · repository decoder decode.py', f'decode.json_tree(open("{F["config"]}").read(), ...)'),
    'image': ('Signed S-record view · native decoder plus checkpoint search (decode.py)', f'decode.image_tree(open("{F["image"]}","rb").read(), ..., checkpoint, genesis)'),
    'device': ('Repository view of se.pem and the native token · decode.py', 'decode.device_tree(se.pem, chain files, native token)'),
}
RAW = {
    'receipt': [('Host record (receipt.json)', F['record'])],
    'iat': [('Host record (receipt.json)', F['record'])],
    'update': [('Beacon API JSON', F['update']), ('Packed input (.bin)', F['update_bin'])],
    'checkpoint': [('consensus-config.json', F['config']), ('network.h', F['network_h']), ('Bootstrap JSON', F['bootstrap'])],
    'image': [('Signed image (.s37)', F['image']), ('Owner public key', F['owner'])],
    'device': [('se.pem', check.CHAIN[0]), ('Native token hex', F['native_iat'])],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)
    trees = check.trees(HERE)
    decoders = {}
    for key in DECODERS:
        rel = f'decoded/{key}.txt'
        (HERE / rel).write_text('\n'.join(decode.diag_text(trees[key])) + '\n')
        decoders[key] = lib.decoder(HERE, rel, *DECODERS[key])

    image = decode.image_facts(check.read(HERE, 'image'))
    checkpoint, genesis = check.network_h(HERE)
    at, _ = decode.network_pair(image['measured'], checkpoint, genesis)
    update = check.load(HERE, 'update')['data']
    facts = {'checkpoint_at': f"flash 0x{image['base'] + at:08x}",
             'votes': str(bin(int(update['sync_aggregate']['sync_committee_bits'], 16)).count('1'))}
    notes = lib.annotations(HERE, records, facts)

    objects = [
        dict(id='receipt', title='Finality receipt (chip-final-v1)', subtitle='168 bytes · SiMG301 light-client firmware · 2026-09-22',
             intro=('The chip’s own statement of the Sepolia state it accepted, bound to a caller’s challenge. The Secure Engine never '
                    'sees these fields: the firmware hashes them and passes the hash as the PSA nonce. Select a line for its annotation.')),
        dict(id='iat', title='PSA token over the receipt hash', subtitle='COSE_Sign1 · same Secure Engine key as the native page',
             intro=('Returned right after the receipt. Its nonce is SHA-256(receipt); its ARoT is the light-client image. It carries no '
                    'claim naming the chain state.')),
        dict(id='update', title='Proof inputs: live finality update', subtitle='Beacon API response the chip verified before the receipt',
             intro=('Untrusted input relayed by the host. check.py replays its Merkle proofs to the receipt; the BLS signature was '
                    'verified on the chip only.')),
        dict(id='checkpoint', title='Checkpoint: who supplied it', subtitle='consensus-config.json · written when the image was built',
             intro='The trust anchor for every accepted state. The operator chose the endpoint and compiled the answer into the image.'),
        dict(id='image', title='Signed light-client image', subtitle='Expected ARoT and the compiled checkpoint',
             intro='The ARoT reference is recomputed from these bytes. The measured range includes the checkpoint, so pinning the ARoT pins the checkpoint.'),
        dict(id='device', title='Device key: link to the native SiMG301 page', subtitle='Same SE key and chain as the native SiMG301 page (Related pages)',
             intro=('This receipt and the native page’s 2026-06-12 token were signed by one Secure Engine key. The runs are separate: '
                    'different application image, boot, and date.')),
    ]
    select = {'receipt': '/sha256', 'iat': '/2/-75008', 'update': '/data/finalized_header/beacon',
              'checkpoint': '/checkpoint', 'image': '/network', 'device': '/ueid'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=[lib.raw(HERE, p, l) for l, p in RAW[o['id']]],
                 tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / SiMG301 companion: finality receipt',
        'title': 'SiMG301 finality receipt · annotated decode',
        'lead': ('A light-client prototype on the SiMG301 checked Sepolia finality proofs, then had the Secure Engine sign a hash of the '
                 'state it accepted. This page decodes that receipt and the objects it binds to. It is a component result: no '
                 'registry proof or onboarding step consumed it.'),
        'figure': fig,
        'scope': [{'label': 'Missing links: not an onboarding path',
                   'text': ('No account or storage proof ties a registry decision to the attested state root; no recipient key is read and '
                            'nothing is encrypted. The state is committed only through the nonce hash; the PSA token has no claim naming it.')}],
        'related': [{'label': 'SiMG301 native attestation', 'path': '../silabs-simg301/index.html',
                     'text': 'the device certificate chain, owner key, and a 2026-06-12 token from the same Secure Engine key, decoded in full.'}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Silicon Labs · device-key endorsement',
             'text': 'The token signature verifies under the SE leaf key endorsed by the pinned Silicon Labs chain. It says nothing about the chain state.'},
            {'authority': 'application', 'label': 'Operator · checkpoint and build clock',
             'text': 'The operator fetched the checkpoint over HTTPS and compiled it into the image. It is the root of every accepted state.'},
            {'authority': 'reconstructed', 'label': 'Verifier · image hash',
             'text': 'ARoT = SHA-256 of the retained image, which contains the checkpoint. Pinning the ARoT fixes the code and the anchor.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes, for the token: the SE device key is endorsed only by the Silicon Labs chain. The chain state is authenticated by Sepolia’s sync committee, reached from the operator’s checkpoint.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'No Silicon Labs enrollment. The Beacon API data is public; the operator chose which endpoint to trust for the checkpoint.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes for the token, chain, ARoT, receipt binding, and Merkle proofs (check.py --crypto). The BLS signatures and committee chain were verified on the MCU and by an archived Helios run, not here.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No Silicon Labs service appears. The chip needs a relay for chain data; the relay can withhold newer data but cannot choose the checkpoint or accepted state.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'The host fetches and packs updates and chose the challenge. The intended registry proof check and encryption are not implemented.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'Accepted state lives in RAM; a reset returns to the build checkpoint and build clock. There is no durable rollback protection. Certificate revocation was not checked.'}],
        'commands': ('cd attestation-browsers/silabs-finality\n'
                     'python3 check.py            # page consistency and re-decoding (cbor2, cryptography)\n'
                     'python3 check.py --crypto   # verify_receipt.py, test_receipt.py, key binding, SSZ replay, negative controls'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Archived verifier result (receipt-verified.json)', 'path': F['verified']},
                  {'label': 'Archived negative controls (receipt-negative.json)', 'path': F['negative']},
                  {'label': 'Firmware acceptance log (updates.json)', 'path': F['updates']},
                  {'label': 'Run file manifest (SHA256.json)', 'path': F['run_sha']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"receipt.json SHA-256 {lib.sha256(check.read(HERE, 'record'))} · image SHA-256 {lib.sha256(check.read(HERE, 'image'))}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
