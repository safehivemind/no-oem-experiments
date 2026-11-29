#!/usr/bin/env python3
"""Regenerate the Mac custody page (index.html, decoded/, sources/*.html) from the files here and in ../../data/macos/custody/.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-render Fig. 2 from the typeset manuscript PDF in DIR (needs pdftotext, pdftocairo)
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(HERE.parent / 'macos-app-attest')]
import check  # noqa: E402
import decode  # noqa: E402
import lib  # noqa: E402

LABEL = 'fig:no-oem-protocol'
PDF = 'reference-scaffold-2026-09-22.pdf'
FIG_TEX = 'figures/no-oem-protocol.tex'
CROP = ('-x', '128', '-y', '108', '-W', '358', '-H', '320', '-paperw', '358', '-paperh', '320', '-nocenter')
B = check.B


def resolve_figure(paper, out):
    """Fig. 2 as typeset in the manuscript PDF, cropped from the page the .aux records."""
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    run = lambda *a: subprocess.run(list(a), capture_output=True, check=True).stdout
    if f'Fig. {number}. Proposed on-chain delivery' not in run('pdftotext', '-f', page, '-l', page, str(paper / PDF), '-').decode():
        raise ValueError(f'Paper PDF page {page} does not carry Fig. {number}; PDF and .aux disagree')
    words = re.findall(r'xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">([^<]*)<',
                       run('pdftotext', '-bbox', '-f', page, '-l', page, str(paper / PDF), '-').decode())
    x, y, w, h = (float(CROP[i]) for i in (1, 3, 5, 7))
    inside = lambda b: x <= float(b[0]) and float(b[2]) <= x + w and y <= float(b[1]) and float(b[3]) <= y + h
    body = [b for b in words if float(b[3]) <= y + h + 2]
    fig_words = [b for b in words if b[4] == 'Fig.']
    if not body or not all(inside(b) for b in body if float(b[1]) >= y - 2) or not fig_words or float(fig_words[0][1]) < y + h:
        raise ValueError('Figure crop box no longer matches the typeset figure')
    with tempfile.TemporaryDirectory() as tmp:
        crop = Path(tmp) / 'crop.pdf'
        run('pdftocairo', '-pdf', '-f', page, '-l', page, *CROP, str(paper / PDF), str(crop))
        # Type 3 bitmap fonts: a vector conversion is no sharper, so embed a 300 dpi raster of the crop.
        (out / 'no-oem-protocol.png').write_bytes(run('pdftocairo', '-png', '-r', '300', '-singlefile', str(crop), '-'))
    caption = re.search(r'\\caption\{(.*)\}\s*\\label\{' + LABEL, (paper / FIG_TEX).read_text(), re.S).group(1).strip()
    return {'number': number, 'label': LABEL, 'title': 'Proposed on-chain delivery of a shared key (no custody-run figure exists)',
            'caption': caption,
            'correspondence': ('No paper figure depicts the Mac custody run; this gap is recorded. Fig. 2 is the proposed protocol that the '
                               'prototype approximates. Step 1: the volatile probe binds a fresh receiver (session) key into App Attest; the '
                               'code check is a CDHash predicate. Steps 2 to 4 collapse into one unattested Python coordinator that holds the '
                               'category key, checks the evidence, encrypts to the receiver key and signs the parcel. There is no public '
                               'contract, no holder evidence and no key-possession proof from a holder. Step 5: the probe decrypts the parcel, '
                               'but there is no public key commitment to check it against. The category-key signature over the process nonce '
                               'has no step in the figure, and the coordinator could also have produced it. The Keychain half of the run has '
                               'no counterpart in the figure.'),
            'src': 'figure/no-oem-protocol.png',
            'manuscript': (f'Rendered from paper/{PDF} page {page} (pdftocairo {" ".join(CROP)}, 300 dpi); caption from paper/{FIG_TEX}, '
                           f'label {LABEL}; numbered from paper/{lib.AUX} (SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)

    results = check.crypto(HERE)
    trees = check.trees(HERE)
    trees['keychain'], trees['lifecycle'] = check.comparisons(HERE, results)
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    json_name = 'JSON as written by the run, parsed; repository decoder check.json_tree (lists nested)'
    comp = 'Repository comparison · check.comparisons() over decoded fields, rerun predicates, archived coordinator record'
    specs = {
        'checkin': ('CBOR diagnostic notation · repository decoder ../macos-app-attest/decode.py (not an Apple tool)',
                    f'decode.cbor_tree(open("{B}volatile-first/attestation.cbor","rb").read(), "attestation")'),
        'authdata': ('Authenticator-data layout (WebAuthn / Apple field list) · repository decoder decode.py', 'decode.authdata_tree(cbor2.loads(attestation)["authData"])'),
        'credcert': (f'openssl x509 -text -noout -certopt ext_dump ({version}); nested by decode.openssl_tree',
                     f'openssl x509 -in {check.CREDCERT} -text -noout -certopt ext_dump'),
        'clientdata': (json_name, f'check.json_tree(json.load(open("{B}volatile-first/clientData.bin")))'),
        'decision': (json_name, f'check.json_tree(json.load(open("{B}summary.json")))'),
        'receipt': (json_name, f'check.json_tree(json.load(open("{B}volatile-first/result-1.json")))'),
        'keychain': (comp, 'check.comparisons(HERE, check.crypto(HERE))[0]'),
        'lifecycle': (comp, 'check.comparisons(HERE, check.crypto(HERE))[1]')}
    decoders = {}
    for key, (name, command) in specs.items():
        rel = f'decoded/{key}.txt'
        (HERE / rel).write_text('\n'.join(decode.diag_text(trees[key])) + '\n')
        decoders[key] = lib.decoder(HERE, rel, name, command)
    raw = lambda label, rel: lib.raw(HERE, rel, label)
    f = lambda s, n: f'{B}{s}/{n}'
    raws = {
        'checkin': [raw('attestation.cbor', f('volatile-first', 'attestation.cbor')), raw('keyId.txt', f('volatile-first', 'keyId.txt'))],
        'authdata': [raw('attestation.cbor (contains authData)', f('volatile-first', 'attestation.cbor'))],
        'credcert': [raw('credCert PEM (x5c[0])', check.CREDCERT), raw('Pinned Apple root', check.ROOT_PEM)],
        'clientdata': [raw('clientData.bin', f('volatile-first', 'clientData.bin'))],
        'decision': [raw('summary.json', f'{B}summary.json'), raw('run manifest', f'{B}manifest.json')],
        'receipt': [raw('result-1.json', f('volatile-first', 'result-1.json')), raw('runtime.json', f('volatile-first', 'runtime.json'))],
        'keychain': [raw('custody.json (store)', f('persist-store', 'custody.json')), raw('custody.json (replaced)', f('persist-replaced', 'custody.json')),
                     raw('signature.der (replaced)', f('persist-replaced', 'signature.der'))],
        'lifecycle': [raw('result-1.json (restart)', f('volatile-restart', 'result-1.json')), raw('result-2.json (restart)', f('volatile-restart', 'result-2.json')),
                      raw('result-1.json (modified)', f('volatile-modified', 'result-1.json')), raw('public parcel record', check.PARCELS)]}
    first = check.js(HERE, 'volatile-first/result-1.json')
    facts = {'at': '2026-09-16T18:00Z', 'current': results['current_time_volatile_first'],
             'cd_first': check.extensions(HERE, 'volatile-first')['apple_cd_hash_hash_01'].hex(),
             'cd_modified': check.extensions(HERE, 'volatile-modified')['apple_cd_hash_hash_01'].hex(),
             'cd_store': check.extensions(HERE, 'persist-store')['apple_cd_hash_hash_01'].hex(),
             'cd_replaced': check.extensions(HERE, 'persist-replaced')['apple_cd_hash_hash_01'].hex(),
             'native_cd': ', '.join(sorted({r['cdhash'][:8] + '…' for r in json.loads((HERE.parent / 'macos-app-attest/evidence/historical-matrix-verdict.json').read_text())['results']})), 'category_pub': first['public_key'][:12] + '…'}
    notes = lib.annotations(HERE, records, facts)
    objects = [
        dict(id='checkin', title='Check-in: App Attest attestation of the first memory-only process',
             subtitle='volatile-first/attestation.cbor · custody run 2026-09-16T17:35Z · macOS 27.0, M4 Pro Mac mini',
             intro=('Each launch of the memory-only probe generated a new App Attest key and attested it with a SHA-256 of clientData, '
                    'which names a fresh receiver key. This is the evidence the coordinator checked before any release. '
                    'Select a line to see its annotation.')),
        dict(id='authdata', title='Its authenticator data: the attested CDHash',
             subtitle='authData from the object above · split by the WebAuthn layout',
             intro='The code-policy input is apple_cd_hash_hash_01. Apple’s certificate binds these bytes and clientData through the nonce extension.'),
        dict(id='credcert', title='Credential certificate: the nonce that binds authData and clientData',
             subtitle='credCert (x5c[0]) · issued by Apple App Attestation CA 1 · the same root as the native page',
             intro=('Only the leaf is decoded here; the native macOS page decodes a full chain of the same form. The nonce extension carries '
                    'SHA-256(authData ‖ SHA-256(clientData)).')),
        dict(id='clientdata', title='clientData: the receiver key the release is encrypted to',
             subtitle='volatile-first/clientData.bin · written by the probe, hashed into the attestation',
             intro='The probe generated a P-256 key-agreement key in RAM and put its public half here. Apple never sees this JSON, only its hash.'),
        dict(id='decision', title='The coordinator’s record: decisions, keys and limitations',
             subtitle='summary.json · written by run_experiment.py on the controller host, not by the Mac or Apple',
             intro='This is the releasing authority’s own log. check.py recomputes each admission from the attestations instead of trusting it.'),
        dict(id='receipt', title='Release evidence: the category key signs the process nonce',
             subtitle='volatile-first/result-1.json · written by the probe after decrypting parcel-1',
             intro=('A valid signature under the category public key over this process’s nonce shows that some holder of the category key signed '
                    'after the challenge was chosen. The coordinator also held that key.')),
        dict(id='keychain', title='Keychain path: modified code keeps using the stored key',
             subtitle='persist-store (honest) vs persist-replaced (modified, same Team ID, bundle ID and access group)',
             intro=('The approved-code predicate rejects the replacement, yet the replacement signs its own fresh nonce with the key the honest '
                    'build stored. A rejection cannot retract what was already stored under the app identity.')),
        dict(id='lifecycle', title='Memory-only path: first release, restart, replay and modified code',
             subtitle='volatile-first, volatile-restart, volatile-modified · parcels in run order',
             intro=('Every release is tied to one process: a fresh receiver key, a fresh check-in and a fresh approved-code decision. '
                    '“rerun” rows are executed by check.py --crypto; “result (probe)” rows are what the probe wrote; “archived” rows are the coordinator’s log.')),
    ]
    select = {'checkin': '/authData', 'authdata': '/extensions/apple_cd_hash_hash_01',
              'credcert': '/Certificate/Data/X509v3 extensions/1.2.840.113635.100.8.2', 'clientdata': '/ephemeral_public_key',
              'decision': '/decisions/2/admission', 'receipt': '/signature',
              'keychain': '/rerun/signature.der over own nonce, Keychain key', 'lifecycle': '/deliveries'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes.get(o['id'], {}), select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / macOS 27 App Attest · companion',
        'title': 'Mac custody: a fresh code check before each secret release · annotated run',
        'lead': ('One run on the Mac mini, 2026-09-16. A memory-only probe proves its current CDHash and a fresh receiver key through App Attest; '
                 'a single coordinator checks that evidence and only then encrypts the category key to that receiver key. '
                 'A Keychain-storing probe, replaced by modified code, shows what the same check cannot undo.'),
        'figure': fig,
        'scope': [{'label': 'Who decided',
                   'text': ('One unattested Python process (run_experiment.py) on the lab controller. It held the category key and the '
                            'parcel-signing key, chose the approved CDHash, decided admission and signed parcels. A rejection never retracts '
                            f'a released key. This is a different run from the native macOS page. Checks run at {facts["at"]}.')}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Apple · check-in endorsement',
             'text': 'credCert ← Apple App Attestation CA 1 ← pinned root authenticates the App Attest key, the attested CDHash and, through the nonce, the receiver key.'},
            {'authority': 'reconstructed', 'label': 'Retained executable · approved CDHash',
             'text': 'The approved value is the CodeDirectory hash of the honest probe the coordinator built and launched first. The executable is withheld; the extraction ran at the original build.'},
            {'authority': 'application', 'label': 'Coordinator · release authority',
             'text': 'One unattested coordinator picks the approved CDHash, holds the category key, and signs parcels with a key pinned in the probe source. Nothing outside it constrains a release.'}],
        'related': [{'label': 'macOS App Attest (native page)', 'path': '../macos-app-attest/index.html',
                     'text': 'The six-step evidence-20260916 run: the full certificate chain, the CodeDirectory behind a CDHash, and modified code reusing an enrolled key.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes, per check-in: each process enrolls a new App Attest key, and Apple’s chain authenticates its authData and nonce. The parcel and category signatures involve no Apple key.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Yes. attestKey calls Apple and needs an app signed under an Apple developer Team ID with the CDhash opt-in, so each fresh check-in needs Apple’s service.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes, for issued evidence: check.py --crypto checks all five check-ins offline at 2026-09-16T18:00Z.'},
            {'title': '4. Is a manufacturer verdict needed per release?',
             'text': 'No Apple verdict. The coordinator’s own decision gates each release; it ran verifier/core.py in-process.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'No separate service; SSH carries public attestations and ciphertexts only.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'The credCerts are valid for three days (2026-09-15 to 09-18). The category key has no expiry; losing every live holder loses it.'}],
        'commands': ('cd attestation-browsers/macos-custody\n'
                     'python3 check.py            # page consistency and re-decoding (cbor2, cryptography)\n'
                     'python3 check.py --crypto   # verifier core at 2026-09-16T18:00Z, independent checks, negative controls (openssl)'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'},
                  {'label': 'Public parcel record (ciphertexts replaced by SHA-256)', 'path': check.PARCELS},
                  {'label': 'Pinned parcel-authority key (NetworkKey.swift)', 'path': f'{B}NetworkKey.swift'},
                  {'label': 'Coordinator source excerpt', 'path': 'sources/run_experiment.py.excerpt.txt.html'},
                  {'label': 'Probe source excerpt', 'path': 'sources/Custody.swift.excerpt.txt.html'},
                  {'label': 'Custody RESULTS.md', 'path': 'sources/custody-RESULTS.md.html'},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"custody run {check.RUN} · volatile-first CDHash {facts['cd_first']}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
