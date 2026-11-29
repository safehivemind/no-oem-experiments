#!/usr/bin/env python3
"""Regenerate the NXP ELE page (index.html, decoded/, sources/*.html) from the files in this directory.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR
"""
import argparse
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

LABEL = 'fig:attestation-schematics-mcu'
FIG = 'figures/attestation-schematics/'
TABLE10 = 'check.py --crypto extracts the four Table 10 sha_fw values from the pinned Security Target text.'
FACTS = {
    'imx93': dict(
        device='i.MX 93, FRDM-IMX93',
        producer=('U-Boot ele_attest command added in this project (retained ele_api.c), run on the FRDM-IMX93 on 2026-08-26. The command '
                  'sends DEVICE ATTESTATION (0xDB) to the ELE and prints the 272-byte buffer; the .hex files are those printed lines.'),
        soc_id_reference='No i.MX 93 expected value is retained.', requester='the U-Boot ele_attest command (argument deadbeef)',
        nonce_reference=('ele_attest deadbeef: the command right-aligns the hex argument in 16 bytes. The second capture used cafe1234. '
                         'Only the file names record the arguments; the harness log is not retained.'),
        nonce_consumer='check.py --crypto compares both captures with their arguments; an altered expected value is rejected.',
        sha_fw_reference='', sha_fw_consumer=''),
    'rt1189': dict(
        device='RT1189, MIMXRT1180-EVK',
        producer=('tlock_demo CM7 firmware, RAM-loaded with gdb on 2026-05-17. Its ELE_ATTEST UART command calls the MCUXpresso SDK '
                  'ELE_Attest and prints the 272-byte response. The firmware reports chip=MIMXRT1189CVM8C; soc_id itself says only RT1180 family.'),
        soc_id_reference='', requester='the tlock_demo ELE_ATTEST command',
        nonce_reference='0x…01, the nonce recorded for both captures (file names nonce01_a/b; first-light.md).',
        nonce_consumer='check.py --crypto compares; the two captures share the nonce and differ only in signature (ECDSA is randomized).',
        sha_fw_reference=('The four ELE firmware hashes in NXP\'s Table 10 (base, alt, EL2Go, OEM provisioning). This capture reports all zeros, '
                          'which matches none. The capture record attributes the zero to debugger loading, but the RT1186 report was also '
                          'RAM-loaded and is non-zero, so the cause is not established.'),
        sha_fw_consumer=TABLE10),
}


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'microcontrollers.svg').write_bytes((paper / FIG / 'microcontrollers.svg').read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'Four microcontroller interfaces',
            'caption': lib.tex_caption((paper / FIG / 'diagrams.tex').read_text(), LABEL),
            'correspondence': ('Bottom-right panel, “NXP · ELE” (outlined). “Evidence” is the DEVICE ATTESTATION report below. The '
                               'break in the dashed “Endorsements” path is the missing NXP binding for the signing key; “restricted*” '
                               'refers to documentation access, which is not the same thing as a rule for delivering signer keys. '
                               'The broken rust Attester → App arrow is the absence of any application measurement in the report.'),
            'highlight': {'x': 51, 'y': 47.5, 'w': 47.5, 'h': 44.5}, 'src': 'figure/microcontrollers.svg',
            'manuscript': (f'Manuscript source: paper/{FIG}diagrams.tex, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def resolve(records, paths, facts=None):
    text = json.dumps(paths)
    if facts is not None:
        text = re.sub(r'\{\{(\w+)\}\}', lambda m: facts[m.group(1)], text)
    return {p: {**a, 'sources': [lib.excerpt(records, HERE, s['source'], s['quote']) for s in a.get('sources', [])]}
            for p, a in json.loads(text).items()}


def device_facts(key):
    f = decode.fields(check.report(HERE, key))
    return dict(FACTS[key], soc_id=f'0x{f["soc_id"]:04x}', soc_rev=f'0x{f["soc_rev"]:04x}', uid=f['uid'].hex(),
                sha_rom_patch=f['sha_rom_patch'].hex(), sha_fw=f['sha_fw'].hex(), imem_state=f'0x{f["imem_state"]:02x}', nonce=f['nounce'].hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)
    sidecar = json.loads((HERE / 'annotations.json').read_text())
    tree, decoders, raws, notes = {}, {}, {}, {}

    for key in check.SHOWN:
        tree[key] = decode.report_tree(check.report(HERE, key))
        (HERE / f'decoded/{key}.txt').write_text('\n'.join(decode.diag_text(tree[key])) + '\n')
        decoders[key] = lib.decoder(HERE, f'decoded/{key}.txt',
                                    'Struct view · repository decoder decode.py (layout from NXP imx-secure-enclave headers; not an NXP tool)',
                                    f'decode.diag_text(decode.report_tree(bytes.fromhex(open("{check.path(key, 0)}").read())))')
        d, names, pem = check.DEVICES[key]
        raws[key] = [lib.raw(HERE, d + n, f'Capture {n}') for n in names] + [lib.raw(HERE, d + pem, 'Recovered key')]
        merged = {p: dict(a, **sidecar[key].get(p, {})) for p, a in sidecar['report'].items()}
        notes[key] = resolve(records, merged, device_facts(key))
    raws['rt1189'].append(lib.raw(HERE, check.KEY_TEXT['rt1189'], 'board1 key record'))

    texts = [check.pkey_text(HERE / check.path(k)) for k in check.DEVICES]
    labels = ['i.MX 93 · FRDM-IMX93', 'RT1189 · MIMXRT1180-EVK', 'RT1186 · FRDM-IMXRT1186']
    tree['signers'] = {'p': '', 'o': '', 'm': 'bare public keys, one per device', 'c': [
        {'p': f'/{i}', 'k': f'[{i}] {label}  ({Path(check.path(k)).name})', 'o': '', 'c': decode.pkey_tree(t, f'/{i}')}
        for i, (k, label, t) in enumerate(zip(check.DEVICES, labels, texts))]}
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    (HERE / 'decoded/signers.openssl.txt').write_text('\f\n'.join(texts))
    decoders['signers'] = lib.decoder(HERE, 'decoded/signers.openssl.txt', f'openssl pkey -pubin -text -noout, one block per key ({version})',
                                      'openssl pkey -pubin -in <pem> -text -noout', note='Tree view joins the indented pub: hex lines into one value.')
    raws['signers'] = [lib.raw(HERE, check.path(k), f'{Path(check.path(k)).name} ({k})') for k in check.DEVICES] + [
        lib.raw(HERE, check.VERIFIER + 'nxp.py', 'nxp.py'), lib.raw(HERE, check.VERIFIER + 'recover_verify.py', 'recover_verify.py'),
        lib.raw(HERE, check.RT_CHECK, '2026-09-22 RT signature check')]
    notes['signers'] = resolve(records, sidecar['signers'])

    tree['container'] = decode.json_tree(json.loads((HERE / check.CONTAINER).read_text()))
    decoders['container'] = lib.decoder(HERE, check.CONTAINER, 'JSON record as written (keys in file order)', f'json.load(open("{check.CONTAINER}"))')
    raws['container'] = [lib.raw(HERE, check.VERIFIER + 'compare-imx93-firmware.py', 'compare-imx93-firmware.py'),
                         lib.raw(HERE, check.RECORDS + 'imx93-offline-reproduction.json', 'Offline reproduction record')]
    notes['container'] = resolve(records, sidecar['container'])

    objects = [
        dict(id='imx93', title='i.MX 93 DEVICE ATTESTATION report',
             subtitle='FRDM-IMX93 · nounce …deadbeef · captured 2026-08-26',
             intro=('The ELE on an i.MX 93 wrote this 272-byte response to a U-Boot command we added. Field names are NXP\'s struct '
                    'members, including its spelling nounce. A second capture from the same chip (…cafe1234) differs only in nounce and '
                    'signature. Select a line to see its annotation.')),
        dict(id='signers', title='Recovered signer keys: the broken link',
             subtitle='Three bare P-384 public keys · recovered from our own captures · no certificate',
             intro=('Each report verifies under a key recovered from two of that device\'s signatures. That shows both reports came from '
                    'one key holder. Nothing here shows the holder is an NXP ELE: no NXP certificate or signed record binds a UID to a key.')),
        dict(id='container', title='i.MX 93 ELE firmware-container record',
             subtitle='Why sha_fw names NXP firmware · read-only inspection on 2026-09-17 · container not included',
             intro=('The i.MX 93 sha_fw equals the plaintext-digest field of NXP\'s encrypted ELE firmware container. This is a '
                    'repository record of that comparison; check.py compares the report with the record, not with the container.')),
        dict(id='rt1189', title='RT1189 report (MIMXRT1180-EVK)',
             subtitle='A different part and board · nounce …01 · captured 2026-05-17',
             intro=('Same response layout from an RT1180-family microcontroller. soc_id, soc_rev and the ROM-patch hash equal NXP\'s '
                    'published RT1180 values (Table 10); sha_fw is zero.')),
    ]
    select = {'imx93': '/signature', 'signers': '', 'container': '/iv_plaintext_sha256', 'rt1189': '/d_info/sha_rom_patch'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=tree[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / NXP EdgeLock Secure Enclave',
        'title': 'NXP ELE device attestation · annotated decode',
        'lead': ('Three NXP chips signed these reports inside their EdgeLock Secure Enclave. The signatures check, but only under keys '
                 'we recovered from the signatures themselves. No retained material shows that NXP vouches for those keys, and the '
                 'report measures NXP\'s enclave firmware, not the application.'),
        'figure': fig,
        'scope': [{'label': 'Broken trust link',
                   'text': ('Each report verifies under a P-384 key recovered from two of that device\'s own signatures. Not established: '
                            'that NXP issued or vouches for any of the keys. check.py --crypto shows a self-generated key passing the same checks.')}],
        'related': [{'label': 'STM32H573 Secure Manager', 'path': '../stm32h573/index.html',
                     'text': 'Another restricted endorsement, where a recovered issuer key also stands in for a vendor CA certificate.'}],
        'routes': [
            {'authority': 'neutral', 'label': 'Checked · report → recovered key',
             'text': 'ECDSA P-384 over SHA-384 of bytes [0,176) verifies under the key recovered from the same device\'s two signatures.'},
            {'authority': 'neutral', 'label': 'Not established · key → NXP',
             'text': 'No certificate, issuer, or NXP-authenticated database record. UG10189 (i.MX 91) names an "NXP Database"; no access route or signed response was obtained.'},
            {'authority': 'manufacturer', 'label': 'NXP · published values',
             'text': 'RT1180 Table 10 gives soc_id, soc_rev, the ROM-patch hash and four ELE firmware hashes; the i.MX 93 sha_fw equals NXP\'s container digest. All describe NXP silicon and firmware.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes. The RT1180 Security Target names the signer as NXP DIE ATTEST AUTH, P-384. A verifier needs that key authenticated as NXP\'s for the reported UID; only recovered keys are held.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Unresolved. UG10192 (RT1180) comes through an NXP FAE or sales contact, and the i.MX 93 ELE guides through a MyNXP login. Those gates cover documents, not how NXP delivers signer keys.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'The signature, yes: check.py --crypto does it offline. Whether the key is NXP\'s cannot be checked with the retained material.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No NXP appraisal service appears in the report format or in NXP\'s host library.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'The tlock_demo contract calls IELEVerifier.verifyCertChain; the only implementation in the repository is MockELEVerifier, and no ELE certificate exists to pass it. Not exercised here.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'Nothing carries a validity period. Freshness rests on the nounce, which here was fixed in capture commands.'}],
        'commands': ('cd attestation-browsers/nxp-ele\n'
                     'python3 check.py            # page consistency and re-decoding (openssl)\n'
                     'python3 check.py --crypto   # recovery, signatures, NXP values, negative controls, self-generated key (cryptography, ecdsa)'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'RT1186 capture a (not displayed)', 'path': check.path('rt1186', 0)},
                  {'label': 'RT1186 capture b (not displayed)', 'path': check.path('rt1186', 1)},
                  {'label': 'RT1186 key record (board2)', 'path': check.KEY_TEXT['rt1186']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"i.MX 93 capture hex SHA-256 {lib.sha256((HERE / check.path('imx93', 0)).read_bytes())}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
