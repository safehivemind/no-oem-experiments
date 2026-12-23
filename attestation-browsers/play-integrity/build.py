#!/usr/bin/env python3
"""Regenerate the Play Integrity (standard) page (index.html, decoded/, sources/*.html) from the files here.

Needs ../pixel6a/decode.py (the Key Attestation decoder) and openssl. The figure is the committed
figure/figure.json: the Pixel figure of ../pixel6a with the right (Play Integrity) panel outlined.
"""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(HERE.parent / 'pixel6a')]
import check  # noqa: E402
import decode  # noqa: E402  (../pixel6a/decode.py)
import lib  # noqa: E402
import pi_decode  # noqa: E402

F = check.FILES


def chain_object(ev):
    (HERE / F['chain']).write_text(check.chain_pem(ev['cap']))
    ders = decode.pem_ders((HERE / F['chain']).read_text())
    texts = []
    for d in ders:
        pem = b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(d) + b'-----END CERTIFICATE-----\n'
        texts.append(subprocess.run(['openssl', 'x509', '-text', '-noout', '-certopt', 'ext_dump'], input=pem,
                                    capture_output=True, check=True).stdout.decode())
    ext = decode.leaf_extension(ders[0])
    kd = decode.keydesc_tree(ext, decode.ext_node_path(0))
    rel = 'decoded/key-attestation-chain.txt'
    (HERE / rel).write_text('\f\n'.join(texts + ['\n'.join(decode.diag_text({'p': '', 'o': 'SEQUENCE {', 'e': '}', 'c': kd})) + '\n']))
    names = [re.search(r'^        Subject: (.*)$', t, re.M).group(1) for t in texts]
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    return decode.chain_tree(texts, names, ext), lib.decoder(
        HERE, rel, f'openssl x509 -text -certopt ext_dump ({version}) + KeyDescription · Pixel 6a repository decoder ../pixel6a/decode.py',
        'openssl x509 -in <cert> -text -noout -certopt ext_dump; decode.keydesc_tree(extnValue)')


def text_object(tree, rel, name, command, **extra):
    (HERE / rel).write_text(pi_decode.text(tree))
    return lib.decoder(HERE, rel, name, command, **extra)


def main():
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, None, None)
    ev = check.load(HERE)
    raw = lambda label, key: lib.raw(HERE, F[key], label)
    src = lambda name: lib.raw(HERE, 'sources/' + name, name)

    trees, dec = {}, {}
    trees['verdict'] = pi_decode.tree(json.loads(ev['result'])['play_integrity']['payload'])
    dec['verdict'] = text_object(trees['verdict'], 'decoded/verdict.txt', 'JSON as returned by decodeIntegrityToken (tokenPayloadExternal) · tree view by pi_decode.py',
                                 'json.loads(base64.b64decode(server_result.result_b64))["play_integrity"]["payload"]',
                                 note='Taken from the backend’s archived result, not from a Google-signed file: the decode response is unsigned JSON.')
    trees['phone'] = pi_decode.tree(ev['cap']['capture'])
    dec['phone'] = text_object(trees['phone'], 'decoded/phone-submission.txt', 'JSON as posted by the app · tree view by pi_decode.py',
                               'pi_decode.tree(json.load(open("evidence/capture-e93114ac.json"))["capture"])',
                               note='Long base64 values are folded and labelled with their decoded byte length.')
    trees['chain'], dec['chain'] = chain_object(ev)
    raws = {'verdict': [raw('capture-e93114ac.json (server response)', 'capture'), raw('Recorded appraisal', 'recorded'),
                        raw('Earlier verdict (first-play-decode.json)', 'first_decode'), raw('Earlier submission (capture-809337b5.json)', 'first_capture')],
            'phone': [raw('capture-e93114ac.json', 'capture'), src('ReceiptEncoding.java')],
            'chain': [raw('key-attestation-chain.pem', 'chain')]}
    notes = lib.annotations(HERE, records)

    X = decode.ext_node_path(0)
    objects = [
        dict(id='verdict', title='Google’s decoded verdict',
             subtitle='tokenPayloadExternal from decodeIntegrityToken · capture e93114ac, 2026-09-27 17:39:12 UTC',
             intro=('What Google’s server returned when the app’s backend, holding credentials for the linked Cloud project, '
                    'sent it the token below. Every field is Google’s claim. The JSON carries no Google signature, so anyone other '
                    'than the project owner has to trust whoever relays it. Select a field to see its annotation.')),
        dict(id='phone', title='What the phone sent',
             subtitle='The app’s submission to the backend: opaque token, request hash, StrongBox-signed receipt and its key’s chain',
             intro=('integrity_token is the standard Play Integrity token: encrypted for Google, so no one outside Google can read '
                    'it. request_hash is what the app asked Google to put in the verdict: base64url(SHA-256(receipt)). The receipt '
                    'is signed by the StrongBox key whose certificate chain follows.')),
        dict(id='chain', title='Android Key Attestation certificate chain',
             subtitle='StrongBox receipt key of computer.teleport.tracedemo · stock Pixel 6a, locked, verifiedBootState Verified',
             intro=('The same app on the same phone in the same capture, through the path that needs no Google service. Its '
                    'attestationApplicationId names the app’s signing certificate by SHA-256, as hex bytes; the verdict names the '
                    'same certificate as base64url text.')),
    ]
    select = {'verdict': '/appIntegrity/appRecognitionVerdict', 'phone': '/integrity_token',
              'chain': X + '/softwareEnforced/attestationApplicationId/signature_digests/0'}
    for o in objects:
        o.update(decoder=dec[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / Google Pixel 6a',
        'title': 'Play Integrity standard verdict · annotated decode',
        'lead': ('A sideloaded app on a stock, locked Pixel 6a asked Play Integrity for a standard token bound to a receipt it had '
                 'just signed. The phone returns ciphertext. Only the owner of the Google Cloud project linked to the app can turn it '
                 'into a verdict, by sending it to Google’s decodeIntegrityToken endpoint, and a third party cannot decode it at all. '
                 'This page shows the token, the verdict Google returned to our backend, the request hash that binds the two, and '
                 'the StrongBox key attestation from the same capture, whose signer digest equals the verdict’s. The verdict JSON is '
                 'unsigned, so a third party must trust whoever relays it. A companion page shows an attempt to make the relay '
                 'checkable by running the decoding backend in an Intel TDX virtual machine.'),
        'figure': fig,
        'scope': [{'label': 'Where the code signer appears',
                   'text': ('appIntegrity.certificateSha256Digest in Google’s verdict (unpadded base64url) is the SHA-256 of the app '
                            'developer’s signing certificate, hex 6fe5ce3d…2e6b. Whoever holds that private key (the developer, or Google '
                            'under Play App Signing) can sign any other build that gets the same verdict and the same key-attestation signer. The same 32 bytes appear as attestationApplicationId '
                            'signature_digests[0] in the StrongBox key attestation and as the hash of our release certificate. '
                            'The Cloud project number identifies which Google Cloud project may decode the token, not who signed the app.')},
                  {'label': 'Signer, not code',
                   'text': ('certificateSha256Digest names the APK signing certificate. UNRECOGNIZED_VERSION says Google Play has no '
                            'record of this package and certificate; nothing in the verdict names APK bytes.')},
                  {'label': 'Unsigned verdict',
                   'text': ('A relying party other than the project owner sees only what the owner’s backend passes on. The JSON '
                            'carries no Google signature, so the relying party must trust that backend.')}],
        'related': [{'label': 'Pixel 6a key attestation', 'path': '../pixel6a/index.html',
                     'text': 'The Google-free path on an owner-signed image: chain, vbmeta and owner key all checked offline.'},
                    {'label': 'Play Integrity decode inside a TDX backend', 'path': '../play-integrity-tdx-relay/index.html',
                     'text': 'Companion experiment: the same verdict sealed in an Intel TDX quote by the backend that decoded it, and what that does not yet show.'}],
        'routes': [
            {'authority': 'provider', 'label': 'Google Play · per-request verdict',
             'text': 'Token → decodeIntegrityToken (OAuth credentials of the linked Cloud project) → verdict JSON. Google decides every field; the response is not signed.'},
            {'authority': 'manufacturer', 'label': 'Google · StrongBox key endorsement',
             'text': 'Leaf ← StrongBox attestation key ← StrongBox intermediate ← Google root (published key). Checked offline.'},
            {'authority': 'application', 'label': 'App developer · request hash and signer',
             'text': 'The app chooses requestHash = base64url(SHA-256(receipt)); the backend compares it, and compares the signer digest with its release record.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'For the verdict, no signature reaches the relying party at all. Google decrypts and appraises the token on its own server and returns JSON over TLS to the project’s credential holder.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Yes. Decoding needs a Google Cloud project linked to the app in Play Console and a service account with the playintegrity scope. This app was sideloaded, not installed from Play.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Not the verdict. check.py --crypto checks the request-hash binding, and the signer digest against the key attestation, but it cannot decode the token or authenticate Google as the verdict’s author.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'Yes: one decodeIntegrityToken call per token. Google stops a token from being decoded many times, so even the project owner cannot count on reproducing this decode later.'},
            {'title': '5. What does the verdict add to the key attestation?',
             'text': 'Here, MEETS_DEVICE_INTEGRITY and Google’s Play records. The signer digest is the same 32 bytes the StrongBox certificate already carries, and the key attestation also gives the boot key and boot hash, which the verdict omits.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'The token is single-use and the verdict carries a timestamp the backend held to five minutes. The Cloud credentials were a one-hour OAuth token. The key attestation chain runs to 2030.'}],
        'commands': ('cd attestation-browsers/play-integrity\n'
                     'python3 check.py            # page consistency and re-decoding (stdlib)\n'
                     'python3 check.py --crypto   # request hash, signer digest, chain, receipt signature, negative controls (cryptography)'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (pi_decode.py)', 'path': 'pi_decode.py'},
                  {'label': 'Server response for capture e93114ac', 'path': F['capture']},
                  {'label': 'Recorded independent appraisal', 'path': F['recorded']},
                  {'label': 'Google attestation roots (roots.json)', 'path': F['roots']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"capture-e93114ac.json SHA-256 {lib.sha256((HERE / F['capture']).read_bytes())}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
