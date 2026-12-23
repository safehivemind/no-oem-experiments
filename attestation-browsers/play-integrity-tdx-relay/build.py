#!/usr/bin/env python3
"""Regenerate the Play Integrity TDX relay page (index.html, decoded/, sources/*.html) from the files here.

The evidence lives in ../play-integrity/evidence/ and is read through that page's check.load.
The figure is the Intel TDX figure of ../intel-tdx, referenced by figure/figure.json.
"""
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(HERE.parent / 'play-integrity')]
import check  # noqa: E402  (this directory's check.py)
import lib  # noqa: E402
import pi_decode  # noqa: E402

F = check.FILES


def text_object(tree, rel, name, command):
    (HERE / rel).write_text(pi_decode.text(tree))
    return lib.decoder(HERE, rel, name, command)


def main():
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, None, None)
    ev = check.load(HERE)
    raw = lambda label, key: lib.raw(HERE, F[key], label)
    trees = {'result': pi_decode.tree(json.loads(ev['result'])), 'seal': pi_decode.quote_tree(ev['quote'])}
    dec = {'result': text_object(trees['result'], 'decoded/sealed-result.txt', 'JSON result of the backend · tree view by pi_decode.py',
                                 'json.loads(base64.b64decode(server_result.result_b64))'),
           'seal': text_object(trees['seal'], 'decoded/tdx-quote.txt', 'TDX quote v4 at fixed offsets · repository decoder pi_decode.py',
                               'pi_decode.quote_tree(bytes.fromhex(server_result.seal.quote.quote))')}
    raws = {'result': [raw('capture-e93114ac.json (server response)', 'capture')],
            'seal': [raw('capture-e93114ac.json', 'capture'), raw('Recorded DCAP appraisal', 'recorded')]}
    notes = lib.annotations(HERE, records)
    objects = [
        dict(id='result', title='The backend’s result, which the quote seals',
             subtitle='server_result.result_b64 decoded · capture e93114ac, 2026-09-27',
             intro=('The backend wrote Google’s verdict (payload), its own comparisons, and the hash of its release statement into one '
                    'JSON result. These are the exact bytes whose SHA-256 is in the quote’s report_data.')),
        dict(id='seal', title='TDX quote from the backend’s virtual machine',
             subtitle='dstack CVM running the app backend · report_data = SHA-256(result bytes)',
             intro=('A TDX quote is a report signed on the host by Intel’s quoting enclave. It carries the VM’s launch measurements and '
                    '64 bytes of report_data chosen by the code inside. Select a field to see what it shows and what it does not.')),
    ]
    select = {'result': '/play_integrity/payload', 'seal': '/td_report/report_data'}
    for o in objects:
        o.update(decoder=dec[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])
    done = [('report_data', 'The quote’s report_data is SHA-256 of the sealed result bytes, followed by 32 zero bytes. A second quote seals the release statement the result names.'),
            ('Quote signature', 'The quote signature verifies under the attestation key embedded in the quote.'),
            ('Intel collateral', 'An Intel DCAP check (the collateral that ties the quote key to Intel and reports the platform’s security patch level) '
             'gave TCB status UpToDate on 2026-09-27. It is recorded in independent-verification.json and not rerun here.'),
            ('APK signing key', 'The release record (release.statement key_policy in the capture) says the APK signing key was a fresh non-extractable '
             'WebCrypto key generated inside the VM, used for one pinned APK and not persisted or returned. The release statement is sealed by a second quote.')]
    not_done = [('Backend code', 'RTMR3 (the runtime measurement register in which dstack records the app’s compose hash) is not pinned to a published '
                 'backend source. Which code relayed Google’s reply is therefore not verified.'),
                ('Source excerpt', 'The server.ts excerpt shown here is from a local file changed 16 minutes after the capture, so it may differ from the code that ran.'),
                ('Credential', 'The Cloud credential that calls Google sits in the workload’s environment, so whoever deploys the workload could also call Google directly.'),
                ('APK signing key custody', 'Nothing shows the operator could not read the signing key from VM memory or a snapshot (the record’s '
                 'custody_limit says so), and the workload is not pinned (workload_policy: operator-and-daemon-trusted).')]
    lib.render({
        'kicker': 'Attestation browser / Google Pixel 6a · companion experiment',
        'title': 'Play Integrity decode inside a TDX backend: a partly finished repair',
        'lead': ('Plain Play Integrity stops at “our backend asked Google and got this verdict”, which nobody else can check, because the '
                 'verdict JSON is unsigned and only the Cloud project owner can request it. As an optional software repair, the demo ran the '
                 'decoding backend inside a dstack virtual machine on Intel TDX (Trust Domain Extensions, Intel’s hardware-isolated virtual '
                 'machines) and sealed its output in a TDX quote, so that the verdict could become checkable by others. Some of the steps '
                 'needed for that are done and some are not.'),
        'figure': fig,
        'scope': [{'label': 'Done · ' + l, 'text': t} for l, t in done] + [{'label': 'Not done · ' + l, 'text': t} for l, t in not_done],
        'related': [{'label': 'Play Integrity standard verdict', 'path': '../play-integrity/index.html',
                     'text': 'The native path: token, Google’s verdict, request hash and signer digest, with no TDX material.'},
                    {'label': 'Intel TDX quote', 'path': '../intel-tdx/index.html',
                     'text': 'A TDX quote decoded with its RTMR3 event log replay, from a different CVM.'}],
        'routes': [
            {'authority': 'provider', 'label': 'Google Play · verdict',
             'text': 'Token → decodeIntegrityToken, called from inside the CVM with the project’s credential → unsigned JSON.'},
            {'authority': 'neutral', 'label': 'Backend CVM · seal',
             'text': 'report_data = SHA-256(result). Quote signature checked here.'},
            {'authority': 'manufacturer', 'label': 'Intel · quote key endorsement',
             'text': 'PCK chain and TCB status checked once on 2026-09-27 with DCAP collateral; not rerun.'}],
        'objects': objects,
        'commands': ('cd attestation-browsers/play-integrity-tdx-relay\n'
                     'python3 check.py            # page consistency and re-decoding (stdlib)\n'
                     'python3 check.py --crypto   # report_data, quote signatures, recorded measurements, negative controls (cryptography)'),
        'files': [{'label': 'README: sample, checks, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'},
                  {'label': 'Server response for capture e93114ac', 'path': F['capture']},
                  {'label': 'Recorded independent appraisal', 'path': F['recorded']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"capture-e93114ac.json SHA-256 {lib.sha256((HERE / F['capture']).read_bytes())}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
