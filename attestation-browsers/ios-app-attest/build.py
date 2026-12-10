#!/usr/bin/env python3
"""Regenerate the iPhone App Attest page (index.html, evidence/, decoded/, sources/*.html) from ../../data/ios/.

python3 build.py      uses the committed figure/figure.json (Fig. 3c of the full version, rendered from its PDF)
"""
import base64
import json
from pathlib import Path
import subprocess
import sys

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import serialization

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402
import decode  # noqa: E402
import lib  # noqa: E402


def write_decoded(name, tree):
    rel = f'decoded/{name}.txt'
    (HERE / rel).write_text('\n'.join(decode.diag_text(tree)) + '\n')
    return rel


def main():
    (HERE / 'decoded').mkdir(exist_ok=True)
    for name in check.OBJECTS:
        (HERE / f'evidence/objects/{name}.cbor').write_bytes(check.raw(name))
    x5c = cbor2.loads(check.raw('enroll'))['attStmt']['x5c']
    for rel, der in zip(check.CERTS[:2], x5c):
        (HERE / rel).write_bytes(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM))
    records = lib.sources(HERE)
    fig = lib.figure(HERE, None, None)
    trees = check.trees()
    chain_text = check.openssl_text(check.CERTS)
    (HERE / 'decoded/certificate-chain.openssl.txt').write_text(chain_text)
    labels = ['[0] credCert  (x5c[0], row 10)', '[1] Apple App Attestation CA 1  (x5c[1], row 10)',
              '[2] Apple App Attestation Root CA  (pinned trust anchor; not in the evidence)']
    trees['chain'] = {'p': '', 'o': '', 'm': 'leaf → root', 'c': [
        {'p': f'/{i}', 'k': k, 'o': '', 'c': decode.openssl_tree(t, f'/{i}')} for i, (k, t) in enumerate(zip(labels, chain_text.split('\f\n')))]}
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()

    diag = 'CBOR diagnostic notation · ../macos-app-attest/decode.py (repository decoder, not an Apple tool)'
    obj = lambda name: f'decode.cbor_tree(open("evidence/objects/{name}.cbor","rb").read(), "{check.OBJECTS[name][2]}")'
    decoders = {
        'enroll': lib.decoder(HERE, write_decoded('enroll', trees['enroll']), diag, obj('enroll')),
        'authdata': lib.decoder(HERE, write_decoded('authdata', trees['authdata']),
                                'Authenticator-data layout (WebAuthn §6.1 / Apple field list) · repository decoder', 'decode.authdata_tree(attestation["authData"])'),
        'chain': lib.decoder(HERE, 'decoded/certificate-chain.openssl.txt', f'openssl x509 -text -noout -certopt ext_dump, one block per certificate ({version})',
                             'openssl x509 -in <pem> -text -noout -certopt ext_dump',
                             note='Tree nests the unchanged openssl lines by indentation; ext_dump lines keep hex bytes only.'),
        'osversion': lib.decoder(HERE, write_decoded('osversion', trees['osversion']), 'data/ios/os_version.py os_fields() on the two enrollment leaves',
                                 'os_version.os_fields(credCert)'),
        'codedir': lib.decoder(HERE, write_decoded('codedir', trees['codedir']),
                               'check_evidence.describe_code_directory on the honest IPA’s executable, as recorded in data/ios/iphone-20260923/honest/codedirectory.json',
                               'describe_code_directory(zip("honest/export/AppAttestLab.ipa")["Payload/AppAttestLab.app/AppAttestLab"])'),
        'assertion': lib.decoder(HERE, write_decoded('assertion', trees['assertion']), diag + '; authenticatorData split by layout', obj('assertion')),
        'modified': lib.decoder(HERE, write_decoded('modified', trees['modified']), diag + '; authenticatorData split by layout', obj('modified')),
        'matrix': lib.decoder(HERE, write_decoded('matrix', trees['matrix']), 'decode.matrix_tree over the recorded replay output',
                              'decode.matrix_tree(json.load(open("replay-output-at-1790209000.json")))'),
        'xs': lib.decoder(HERE, write_decoded('xs', trees['xs']), diag, obj('xs')),
        'xsassert': lib.decoder(HERE, write_decoded('xsassert', trees['xsassert']), diag + '; authenticatorData split by layout', obj('xsassert'))}
    raw = lambda label, rel: lib.raw(HERE, rel, label)
    db27 = raw('iphone-20260923-snapshot.sqlite (all twelve rows)', check.DB27)
    dbxs = raw('xs18-snapshot.sqlite', check.DBXS)
    raws = {
        'enroll': [raw('attestation, row 10 (CBOR)', 'evidence/objects/enroll.cbor'), db27],
        'authdata': [raw('attestation, row 10 (contains authData)', 'evidence/objects/enroll.cbor')],
        'chain': [raw(Path(p).name, p) for p in check.CERTS],
        'osversion': [raw('os_version-output.jsonl (recorded)', check.IOS + 'os_version-output.jsonl')],
        'codedir': [raw('codedirectory.json (honest)', check.D27 + 'honest/codedirectory.json'),
                    raw('AppAttestLab.ipa (honest, released)', check.D27 + 'honest/export/AppAttestLab.ipa'),
                    raw('AppAttestLab.ipa (modified, released)', check.D27 + 'modified/export/AppAttestLab.ipa')],
        'assertion': [raw('assertion, row 11 (CBOR)', 'evidence/objects/assertion.cbor'), db27],
        'modified': [raw('assertion, row 12 (CBOR)', 'evidence/objects/modified.cbor'), db27],
        'matrix': [raw('replay-output-at-1790209000.json', check.D27 + 'replay-output-at-1790209000.json'),
                   raw('replay-expected.json (2026-09-23)', check.D27 + 'replay-expected.json')],
        'xs': [raw('attestation, XS row 1 (CBOR)', 'evidence/objects/xs.cbor'), dbxs],
        'xsassert': [raw('assertion, XS row 2 (CBOR)', 'evidence/objects/xsassert.cbor'),
                     raw('replay-output-at-1791227400.json', check.DXS + 'replay-output-at-1791227400.json')]}

    replay = check.recorded_replay()
    facts = {'cdhash_honest': replay['reference_cdhashes']['honest'], 'cdhash_modified': replay['reference_cdhashes']['modified']}
    notes = lib.annotations(HERE, records, facts)
    objects = [
        dict(id='enroll', title='Enrollment on iOS 27.2 beta: attestation object, key E',
             subtitle='evidence row 10 · honest build · 2026-09-24 00:02 UTC · iphone-20260923-snapshot.sqlite',
             intro=('attestKey returned this CBOR map after Apple issued a certificate for the new Secure Enclave key. It is the fifth of five '
                    'enrollments in the session; the same key E later signs rows 11 and 12. Select a line to see its annotation.')),
        dict(id='authdata', title='Enrollment authenticator data (row 10)',
             subtitle='authData from the object above · split by the WebAuthn layout Apple’s validation article lists',
             intro=('Flags 0xc0 say an extensions map follows the credential key. That map, inside authData, carries the CDHash; Apple’s '
                    'certificate binds all of authData through the nonce extension: SHA-256(authData ‖ SHA-256(challenge)).')),
        dict(id='chain', title='Certificate chain (row 10)',
             subtitle='credCert and CA 1 from x5c; root pinned from Apple’s published file',
             intro=('Apple App Attestation CA 1 signs a short-lived certificate for the enrolled key; this one was valid from 2026-09-23 00:02 to '
                    '2026-09-26 00:02 UTC. The root is not in the evidence; the verifier pins its SHA-256.')),
        dict(id='osversion', title='OS fields in the credential certificate (extension 1.2.840.113635.100.8.7)',
             subtitle='os_version.py decode of the row-10 leaf and the iPhone XS leaf',
             intro=('Apple does not document this extension. os_version.py splits its context-tagged values; four tags are named after the '
                    'values they hold, the others are shown by number.')),
        dict(id='codedir', title='Signed executable: CodeDirectory behind the honest CDHash',
             subtitle='honest build, from the released IPA · CDHash = SHA-256 of this CodeDirectory blob',
             intro=('The reference value for the attested CDHash comes from the built app, not from the evidence. check.py re-parses this '
                    'view from the executable in the released IPA; replay.py checks every code-page hash before hashing the blob.')),
        dict(id='assertion', title='Fresh assertion: honest build, key E',
             subtitle='evidence row 11 · counter 1 · generated on the phone without contacting Apple',
             intro=('An assertion carries no certificate. The verifier checks it with the key stored at enrollment, over '
                    'SHA-256(authenticatorData ‖ SHA-256(clientData)). The authenticator data repeats the current CDHash.')),
        dict(id='modified', title='Modified build installed over the honest one, same key E',
             subtitle='evidence row 12 · counter 2 · the substitution',
             intro=('The modified build replaced the honest one in place and kept key E. Its assertion verifies under key E and reports '
                    'the modified build’s CDHash, so an approved-hash policy rejects it.')),
        dict(id='matrix', title='All twelve evidence rows, replayed',
             subtitle='iphone-20260923/replay.py at 1790209000 (2026-09-24 00:16 UTC) · recorded output',
             intro=('Five keys (A–E), five enrollments and seven assertions. The identity-only policy accepts every row; the approved-hash '
                    'policy accepts only rows whose running build is the honest one. check.py --crypto reruns the replay and compares.')),
        dict(id='xs', title='iOS 18.5 contrast: enrollment on an iPhone XS',
             subtitle='xs18-snapshot.sqlite row 1 · iOS 18.5 (22F75) · TestFlight build · 2026-10-05 19:06 UTC',
             intro=('The same opt-in on iOS 18.5 adds a cdHash map at the top level of the object, beside authData, not inside it. '
                    'Flags are 0x40: no extensions map, so nothing about the code is under the nonce.')),
        dict(id='xsassert', title='iOS 18.5 contrast: assertion',
             subtitle='xs18-snapshot.sqlite row 2 · counter 1',
             intro=('The assertion also carries cdHash beside the signed authenticatorData. Flipping one byte of it leaves the signature valid.')),
    ]
    select = {'enroll': '/authData', 'authdata': '/extensions/apple_cd_hash_hash_01',
              'chain': '/0/Certificate/Data/X509v3 extensions/1.2.840.113635.100.8.2', 'osversion': '/iOS 27.2 beta, row 10 (key E)/os_version',
              'codedir': '/cdhash', 'assertion': '/authenticatorData/extensions/apple_cd_hash_hash_01',
              'modified': '/authenticatorData/extensions/apple_cd_hash_hash_01', 'matrix': '/row/12', 'xs': '/cdHash', 'xsassert': '/cdHash'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / iPhone App Attest',
        'title': 'iPhone App Attest enrollment, assertions and CDHash · annotated decode',
        'lead': ('On an iPhone running the iOS 27.2 beta (24B5089g), the CDhash opt-in puts the 32-byte CDHash of the running app inside the '
                 'signed authenticator data: under the nonce at enrollment and under the assertion signature every time. A modified build '
                 'installed over the honest one kept the key and reported its own CDHash. On iOS 18.5 the same opt-in puts a 20-byte '
                 'cdHash outside both signatures, so only the iOS 27 behaviour can carry a code-identity policy.'),
        'figure': fig,
        'scope': [{'label': 'What it does not show',
                   'text': ('One iOS 27 phone on a beta build, one developer team, ad hoc distribution (validation category 5). iOS 26 and '
                            'release iOS 27 builds were not tested. The evidence does not name the iOS 27 phone’s model. The credential '
                            'certificates expired between 2026-09-25 23:57 and 2026-09-26 00:03 UTC, so checks run at 1790209000. The released IPAs have the team’s legal '
                            'name overwritten, which leaves slot -2 and the developer certificate in the CMS blob failing while the CDHash '
                            'is unchanged; see the CodeDirectory notes.')}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Apple · endorsement of the key and enrollment data',
             'text': 'credCert ← Apple App Attestation CA 1 ← App Attestation Root CA (pinned). The nonce extension binds authData, and with it the CDHash, to the verifier’s challenge.'},
            {'authority': 'application', 'label': 'Verifier policy · which app identity',
             'text': 'App ID DC9JH5DRMY.dev.dsmack.provider, production environment, validation category 5. Apple assigns the Team ID; this policy decides which one is accepted.'},
            {'authority': 'reconstructed', 'label': 'Built app · reference CDHash',
             'text': 'The approved CDHash is SHA-256 of the CodeDirectory cut from the honest IPA’s executable, with every code-page hash checked against the file.'}],
        'related': [{'label': 'macOS App Attest', 'path': '../macos-app-attest/index.html',
                     'text': 'The same opt-in on a macOS 27 Mac: enrollment, assertion, and modified code reusing the key.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes, once per key: the enrolled key and the authData it binds are trusted only through Apple’s chain. Assertions are signed by the enrolled Secure Enclave key.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Yes. attestKey calls an Apple service, and the app is signed under an Apple developer Team ID with the CDhash opt-in entitlement.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes, with valid cached inputs: check.py --crypto reruns both replays offline at their historical times.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No. Assertions are generated on the phone and verified with the stored key. The receipt’s fraud-metric call was not made.'},
            {'title': '5. Does iOS 18.5 authenticate the code?',
             'text': 'No. Its cdHash is a top-level CBOR value outside authData and outside the assertion signature; the XS replay flips a byte and both objects still verify.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'iOS 27 credCerts: three days (row 10: 2026-09-23 to 09-26). XS credCert: until 2027-06-24. CA 1: until 2030. Root: until 2045. Revocation was not checked.'}],
        'commands': ('cd attestation-browsers/ios-app-attest\n'
                     'python3 check.py            # page consistency, re-decoding, objects vs the snapshots (cbor2, cryptography)\n'
                     'python3 check.py --crypto   # both replays at their historical times, independent checks, negative controls (openssl)'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'iOS 27 replay (replay.py)', 'path': '../../data/ios/iphone-20260923/replay.py'},
                  {'label': 'iOS 18.5 replay (replay.py)', 'path': '../../data/ios/iphone-20261005-xs18/replay.py'},
                  {'label': 'Release redactions (data/ios/README.md)', 'path': '../../data/ios/README.md'},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': (f"honest CDHash {facts['cdhash_honest']} · modified CDHash {facts['cdhash_modified']} · "
                 f"snapshot SHA-256 {lib.sha256((HERE / check.DB27).read_bytes())[:16]}…"),
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
