#!/usr/bin/env python3
"""Regenerate the macOS App Attest page (index.html, decoded/, sources/*.html) from the files here and in ../../data/macos/.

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

LABEL = 'fig:iphone-app-attest'
FIG = 'figures/attestation-schematics/'
TEX = 'reference-scaffold-2026-09-22/exposition-app-attest.tex'
cap = lambda s, n: f'{check.CAPTURES}captures/{s}/{n}'


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'apple-app-attest-iphone.svg').write_bytes((paper / FIG / 'apple-app-attest-iphone.svg').read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'App Attest on iPhone (the paper has no Mac figure)',
            'caption': lib.tex_caption((paper / TEX).read_text(), LABEL).replace('~', ' '),
            'correspondence': 'This is the paper’s iPhone schematic (Fig. 3c), shown for the protocol App Attest shares on both platforms: Apple issues a certificate for an app-bound Secure Enclave key, and the verifier checks it against Apple’s public root. No figure in the paper depicts the Mac path. The outlined blue arrow, “Opt-in reports current CDHash”, holds on the tested macOS 27 Mac as well: the Secure Enclave key authenticates the current CDHash in every enrollment and assertion. The Mac credential certificate also carries a key-ACL extension. The iPhone captures are on the iPhone App Attest page.',
            'highlight': {'x': 13, 'y': 74, 'w': 64, 'h': 23}, 'src': 'figure/apple-app-attest-iphone.svg',
            'manuscript': (f'Manuscript source: paper/{TEX}, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def write_decoded(name, tree):
    rel = f'decoded/{name}.txt'
    (HERE / rel).write_text('\n'.join(decode.diag_text(tree)) + '\n')
    return rel


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)

    results = check.crypto(HERE)
    trees = check.trees()
    trees['compare'] = check.comparison(results)
    chain_text = check.openssl_text(check.CERTS)
    (HERE / 'decoded/certificate-chain.openssl.txt').write_text(chain_text)
    labels = ['[0] credCert  (x5c[0], from attestation.cbor)', '[1] Apple App Attestation CA 1  (x5c[1], from attestation.cbor)',
              '[2] Apple App Attestation Root CA  (pinned trust anchor; not in the evidence)']
    trees['chain'] = {'p': '', 'o': '', 'm': 'leaf → root', 'c': [
        {'p': f'/{i}', 'k': k, 'o': '', 'c': decode.openssl_tree(t, f'/{i}')} for i, (k, t) in enumerate(zip(labels, chain_text.split('\f\n')))]}
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()

    diag = 'CBOR diagnostic notation · repository decoder decode.py (not an Apple tool)'
    decoders = {
        'enroll': lib.decoder(HERE, write_decoded('enroll', trees['enroll']), diag,
                              f'decode.cbor_tree(open("{cap("a-enroll", "attestation.cbor")}","rb").read(), "attestation")'),
        'authdata': lib.decoder(HERE, write_decoded('authdata', trees['authdata']),
                                'Authenticator-data layout (WebAuthn / Apple field list) · repository decoder decode.py',
                                'decode.authdata_tree(cbor2.loads(attestation)["authData"])'),
        'chain': lib.decoder(HERE, 'decoded/certificate-chain.openssl.txt',
                             f'openssl x509 -text -noout -certopt ext_dump, one block per certificate ({version})',
                             'openssl x509 -in <pem> -text -noout -certopt ext_dump',
                             note='Tree nests the unchanged openssl lines by indentation; ext_dump lines keep hex bytes only (offsets and ASCII column dropped).'),
        'codedir': lib.decoder(HERE, 'decoded/codedirectory.json',
                               'Existing repository decoder apple-workspace/macos/check_evidence.py --dump-codedirectory, output recorded at the original build',
                               'python3 check_evidence.py --dump-codedirectory --binary captures/a-enroll/probe  (executable withheld)'),
        'assertion': lib.decoder(HERE, write_decoded('assertion', trees['assertion']), diag + '; authenticatorData split by layout',
                                 f'decode.cbor_tree(open("{cap("a-assert", "assertion.cbor")}","rb").read(), "assertion")'),
        'modified': lib.decoder(HERE, write_decoded('modified', trees['modified']), diag + '; authenticatorData split by layout',
                                f'decode.cbor_tree(open("{cap("b-old-key", "assertion.cbor")}","rb").read(), "assertion")'),
        'compare': lib.decoder(HERE, write_decoded('compare', trees['compare']),
                               'Repository comparison · check.comparison() over decoded fields, rerun predicates, archived verdict',
                               'check.comparison(check.crypto(...))')}
    if (HERE / 'decoded/codedirectory.json').read_text() != '\n'.join(decode.diag_text(trees['codedir'])) + '\n':
        raise ValueError('CodeDirectory tree does not serialize to the recorded decoder output')
    raw = lambda label, rel: lib.raw(HERE, rel, label)
    raws = {
        'enroll': [raw('attestation.cbor (a-enroll)', cap('a-enroll', 'attestation.cbor')), raw('keyId.txt', cap('a-enroll', 'keyId.txt')),
                   raw('clientData.bin (verifier challenge)', cap('a-enroll', 'clientData.bin'))],
        'authdata': [raw('attestation.cbor (contains authData)', cap('a-enroll', 'attestation.cbor'))],
        'chain': [raw(Path(p).name, p) for p in check.CERTS],
        'codedir': [raw('CodeDirectory blob (a-enroll)', 'evidence/codedirectory/a-enroll.bin'),
                    raw('entitlements.plist', cap('a-enroll', 'entitlements.plist')), raw('Info.plist', cap('a-enroll', 'Info.plist'))],
        'assertion': [raw('assertion.cbor (a-assert)', cap('a-assert', 'assertion.cbor')), raw('clientData.bin', cap('a-assert', 'clientData.bin'))],
        'modified': [raw('assertion.cbor (b-old-key)', cap('b-old-key', 'assertion.cbor')), raw('clientData.bin', cap('b-old-key', 'clientData.bin')),
                     raw('CodeDirectory blob (b-old-key)', 'evidence/codedirectory/b-old-key.bin')],
        'compare': [raw('matrix-verdict.json (archived)', 'evidence/matrix-verdict.json'),
                    raw('historical-matrix-verdict.json (archived)', 'evidence/historical-matrix-verdict.json')]}

    import cbor2
    att = (HERE / cap('a-enroll', 'attestation.cbor')).read_bytes()
    facts = {'cdhash_a': results['replay_matrix_rerun'][0]['cdhash'], 'cdhash_b': results['replay_matrix_rerun'][1]['cdhash'],
             'current_time': results['current_time_check_evidence'], 'att_len': f'{len(att):,}',
             'receipt_len': f"{len(cbor2.loads(att)['attStmt']['receipt']):,}"}
    notes = lib.annotations(HERE, records, facts)

    objects = [
        dict(id='enroll', title='Enrollment: App Attest attestation object',
             subtitle='attestation.cbor · honest code, key A · macOS 27.0, M4 Pro Mac mini, 2026-09-16',
             intro=('attestKey returned this CBOR map after Apple’s service issued a certificate for the new Secure Enclave key. '
                    'It is shown in CBOR diagnostic notation with Apple’s field names; the long byte strings are the two '
                    'certificates, the receipt, and the authenticator data, each decoded below. Select a line to see its annotation.')),
        dict(id='authdata', title='Enrollment authenticator data',
             subtitle='authData from the object above · split by the WebAuthn layout Apple’s validation article lists',
             intro=('The Secure Enclave key is not what signs these bytes at enrollment. Apple’s certificate binds them through the '
                    'nonce extension: SHA-256(authData ‖ SHA-256(clientData)). The extensions map carries the opt-in CDHash.')),
        dict(id='chain', title='Certificate chain',
             subtitle='credCert and CA 1 from x5c; root pinned from Apple’s published file',
             intro=('Apple App Attestation CA 1 signs a short-lived certificate for the enrolled key. The root is not in the evidence; '
                    'the verifier pins its SHA-256. Apple’s private extensions are shown as their DER bytes.')),
        dict(id='codedir', title='Signed executable: CodeDirectory behind the CDHash',
             subtitle='The retained honest probe · CDHash = SHA-256 of this CodeDirectory blob',
             intro=('The reference value for the attested CDHash comes from the retained executable, not from the evidence. The '
                    'executable is withheld here because its signature names the author; its CodeDirectory blob is kept, and '
                    'check.py re-derives this view from it.')),
        dict(id='assertion', title='Fresh assertion: honest code, key A',
             subtitle='assertion.cbor (a-assert) · generated on the Mac without contacting Apple · counter 1',
             intro=('An assertion carries no certificate. It is checked with the public key stored from the enrollment, over '
                    'SHA-256(authenticatorData ‖ SHA-256(clientData)). Its authenticator data repeats the current CDHash.')),
        dict(id='modified', title='Modified code reusing key A',
             subtitle='assertion.cbor (b-old-key) · different executable, same Team ID, bundle ID, entitlements and key · counter 2',
             intro=('The app was replaced in place by code that returns 5 instead of 4. It could still use key A. The signature '
                    'verifies under key A, and the assertion reports the new executable’s CDHash.')),
        dict(id='compare', title='What changed, what stayed, which predicate decided',
             subtitle='Honest a-assert versus modified b-old-key; rerun results kept apart from the archived verdict',
             intro=('Decoded values come from the two captures. “rerun predicates” are executed by check.py --crypto with the '
                    'repository verifier at the historical time; “archived verdict” is copied from the 2026-09-16 file.')),
    ]
    select = {'enroll': '/authData', 'authdata': '/extensions/apple_cd_hash_hash_01', 'chain': '/0/Certificate/Data/X509v3 extensions/1.2.840.113635.100.8.2',
              'codedir': '/cdhash', 'assertion': '/authenticatorData/extensions/apple_cd_hash_hash_01',
              'modified': '/authenticatorData/extensions/apple_cd_hash_hash_01', 'compare': '/rerun/approved-code policy: CDHash ∈ {A}'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / macOS 27 App Attest',
        'title': 'macOS App Attest enrollment, assertions and CDHash · annotated decode',
        'lead': ('An App Attest key enrolled on our Mac mini, a fresh assertion from it, and an assertion from modified code '
                 'that reused the same key. Apple’s certificate authenticates the key and the enrollment data; the verifier '
                 'chooses the app identity; the expected CDHash comes from the executable we kept.'),
        'figure': fig,
        'scope': [{'label': 'What it does not show',
                   'text': ('iPhone behaviour (see the iPhone App Attest page), or that a rejected CDHash revokes a secret already released. An App Attest key '
                            'identifies an app installation, not a unique Mac. credCert expired on 2026-09-18, so checks run at the '
                            f'historical time; at the current time check_evidence returns “{facts["current_time"]}”.')}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Apple · key and enrollment endorsement',
             'text': 'credCert ← Apple App Attestation CA 1 ← App Attestation Root CA (pinned). Issuance needs a live Apple call from an app signed under an Apple developer Team ID; checking the issued chain is offline.'},
            {'authority': 'application', 'label': 'Verifier policy · which app identity',
             'text': 'The verifier chooses the App ID (Team ID + signing identifier), production environment, and validation category 3. Apple assigns the Team ID; this policy decides which one is accepted.'},
            {'authority': 'reconstructed', 'label': 'Retained binary · expected CDHash',
             'text': 'The approved CDHash is SHA-256 of the CodeDirectory cut from the kept executable, whose code pages were checked against it at the original build. It is not rebuilt from Probe.swift.'}],
        'related': [{'label': 'iPhone App Attest', 'path': '../ios-app-attest/index.html',
                     'text': 'The same opt-in on an iPhone: iOS 27.2 beta signs the CDHash; iOS 18.5 reports it outside the signatures.'},
                    {'label': 'macOS Keychain custody', 'path': '../macos-custody/index.html',
                     'text': 'The separate custody run: modified code under the same Team ID and bundle ID read the Keychain item stored by the honest build.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes, once: the enrolled key and its nonce binding are trusted only through Apple’s chain. Later assertions are signed by the enrolled Secure Enclave key, not by Apple.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Yes. attestKey calls an Apple service, and the app is signed under an Apple developer Team ID with the CDhash opt-in entitlement.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes, with valid cached inputs: check.py --crypto verifies chain, nonce, ACL, key, CDHash and assertions offline at 2026-09-16T14:00Z. The credCert is valid for three days.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No. Assertions are generated on the device and verified with the stored key. The receipt’s optional fraud-metric call was not made.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'No. The verifier is verifier/core.py run locally; its only subprocess is openssl verify for the chain.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'credCert: 2026-09-15 to 09-18. CA 1: until 2030. Root: until 2045. A new key needs a new Apple enrollment. Revocation was not checked.'}],
        'commands': ('cd attestation-browsers/macos-app-attest\n'
                     'python3 check.py            # page consistency and re-decoding (cbor2, cryptography)\n'
                     'python3 check.py --crypto   # verifiers at 2026-09-16T14:00Z, independent checks, negative controls (openssl)'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Existing check_evidence.py', 'path': 'evidence/macos/check_evidence.py'},
                  {'label': 'Existing replay_matrix.py', 'path': 'evidence/macos/replay_matrix.py'},
                  {'label': 'Archived six-step verdict', 'path': 'evidence/matrix-verdict.json'},
                  {'label': 'Evidence manifest (2026-09-16)', 'path': 'evidence/manifest.json'},
                  {'label': 'Probe source (Probe.swift)', 'path': 'sources/Probe.swift.html'},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': (f"attestation.cbor SHA-256 {lib.sha256(att)} · honest CDHash {facts['cdhash_a']} · modified CDHash {facts['cdhash_b']}"),
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
