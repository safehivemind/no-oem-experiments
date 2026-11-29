#!/usr/bin/env python3
"""Regenerate the Intel TDX page (index.html, evidence/raw, decoded/, sources/*.html) from local files.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR

The quote, boot digests, compose document and RTMR3 events are re-derived from the dstack record in
../../data/dstack/tdx-sample-20260923/. evidence/dcap-qvl-decode.json is the unchanged stdout of
`dcap-qvl decode evidence/raw/tdx-quote.bin` (dcap-qvl-cli 0.6.3); this script does not need the CLI.
"""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402
import decode  # noqa: E402
import lib  # noqa: E402
from tree import json_tree  # noqa: E402

LABEL = 'fig:intel-attestation-paths'
FIG = 'figures/intel-attestation/'


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'intel-comparison.svg').write_bytes((paper / FIG / 'intel-comparison.svg').read_bytes())
    caption = ' '.join(lib.tex_caption((paper / FIG / 'comparison.tex').read_text(), LABEL).split())
    return {'number': number, 'label': LABEL, 'title': 'Intel attestation paths',
            'caption': caption.replace('--', '–').replace(' .', '.'),
            'correspondence': ('Right panel, “TDX · DCAP” (outlined). The Quote is the object below; the dashed “Intel · PCS / mirror” '
                               'path is the collateral that authenticates the certificate chain and TCB status, none of which this page '
                               'retains. The blue arrow to the TD image is the boot measurement (MRTD, RTMR0–2). The cloud-owner POE path '
                               'is not part of this capture.'),
            'highlight': {'x': 50.5, 'y': 1, 'w': 48.5, 'h': 76}, 'src': 'figure/intel-comparison.svg',
            'manuscript': (f'Manuscript source: paper/{FIG}comparison.tex, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def write_evidence():
    """Derived evidence: selected bytes from the archived record, plus the input files evidence/verify.py reads."""
    raw, events, compose = check.record(HERE)
    (HERE / 'evidence/raw').mkdir(parents=True, exist_ok=True)
    (HERE / check.FILES['quote']).write_bytes(raw)
    lib.write_json(HERE / check.FILES['boot'], check.boot_digests(events))
    (HERE / check.FILES['compose']).write_bytes(compose)
    lib.write_json(HERE / 'evidence/claims.json', [])
    lib.write_json(HERE / 'evidence/sources.json', {})
    names = ['claims.json', 'raw/boot-digests.json', 'raw/tdx-quote.bin', 'sources.json', 'verify.py']
    lib.write_json(HERE / 'evidence/manifest.json', {'files': {n: {'sha256': lib.sha256((HERE / 'evidence' / n).read_bytes()),
                                                                 'bytes': (HERE / 'evidence' / n).stat().st_size} for n in names}})
    (HERE / 'decoded').mkdir(exist_ok=True)
    lib.write_json(HERE / check.FILES['events'], check.rtmr3_events(events))
    lib.write_json(HERE / check.FILES['certs'], decode.decode_quote_certificates(raw))
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    raw = write_evidence()
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)
    notes = lib.annotations(HERE, records)
    F = check.FILES
    objects = [
        dict(id='quote', title='TDX quote', subtitle='dcap-qvl decode · original field names and nesting',
             intro=('An Intel TDX version-4 quote from a short-lived Phala Cloud dstack CVM (September 2026). This is the unchanged '
                    'JSON printed by dcap-qvl-cli 0.6.3, distinct from the dcap-qvl 0.3.0 library dstack locks. Select a line to see '
                    'where its value comes from, whether dstack compares it with a reference, and where that decision is made.'),
             decoder=lib.decoder(HERE, F['dcap'], 'dcap-qvl-cli 0.6.3 · unchanged JSON stdout', 'dcap-qvl decode evidence/raw/tdx-quote.bin'),
             raw=[lib.raw(HERE, F['quote'], 'Raw quote (5006 bytes)'), lib.raw(HERE, check.RECORD, 'dstack attestation record')],
             tree=json_tree(json.loads((HERE / F['dcap']).read_text())), select='/report/TD10/rt_mr3'),
        dict(id='events', title='RTMR3 event sequence', subtitle='Related object · from the event log beside the quote, not inside it',
             intro=('The quote carries only the final RTMR3. These are the recorded RTMR3 events in log order; replaying their digests '
                    'reproduces the signed register. Four identity payloads are kept; the others are omitted and only their digests '
                    'enter the replay.'),
             decoder=lib.decoder(HERE, F['events'], 'Ordered event digests · check.rtmr3_events (repository code)',
                                 'check.rtmr3_events(tcb_info.event_log of the dstack record)'),
             raw=[lib.raw(HERE, F['compose'], 'Compose document (compose-hash input)'), lib.raw(HERE, check.RECORD, 'dstack attestation record')],
             tree=json_tree(json.loads((HERE / F['events']).read_text())), select='/2/event_payload'),
        dict(id='certs', title='PCK certificate chain', subtitle='Related object · decoded from the quote’s certification data',
             intro=('The three certificates nested in the quote’s type-5 certification data. Listing them is not validating them: '
                    'dcap-qvl checks the chain against its own compiled-in Intel root with fetched CRLs.'),
             decoder=lib.decoder(HERE, F['certs'], 'decode.py · repository decoder (cryptography x509, Intel SGX extension names)',
                                 'decode.decode_quote_certificates(open("evidence/raw/tdx-quote.bin","rb").read())'),
             raw=[lib.raw(HERE, F['quote'], 'Raw quote (chain inside)')],
             tree=json_tree(json.loads((HERE / F['certs']).read_text())), select='/0/subject'),
    ]
    for o in objects:
        o['annotations'] = notes[o['id']]

    lib.render({
        'kicker': 'Attestation browser / Intel TDX',
        'title': 'TDX quote · annotated decode',
        'lead': ('Intel collateral authenticates the platform and its quoting key. The expected launch measurements, the application '
                 'identities in the event log, and the KMS authorization policy come from other places. Each field note names which.'),
        'figure': fig,
        'scope': [{'label': 'No Intel collateral retained',
                   'text': ('dstack fetches TCBInfo, QE identity and CRLs for each verification and keeps none; at the pinned dcap-qvl 0.3.0 '
                            'the source is Intel PCS when pccs_url is unset. None was saved for this capture, so Intel endorsement, '
                            'collateral freshness and TCB status are described from source, not rerun.')}],
        'related': [{'label': 'Mac–dstack transfer', 'path': '../mac-dstack-transfer/index.html',
                     'text': 'A different dstack record, with an on-chain KMS: one participant in the 16 September 2026 Mac–dstack interop run.'}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Intel signed collateral',
             'text': 'DCAP QVL checks signed TCBInfo, certificate chains, CRLs, validity time and a separately pinned Intel root locally. Collateral comes from PCCS/PCS or a valid cache; no live Intel appraisal is required.'},
            {'authority': 'reconstructed', 'label': 'OS measurement',
             'text': 'Expected MRTD and RTMR0–2 can be reconstructed from an OS image and VM configuration (dstack-mr). Trust Center also has a route that relies on a configured dstack-verifier service.'},
            {'authority': 'application', 'label': 'Phala KMS policy',
             'text': 'This CVM used Phala Cloud’s KMS, with no DstackKms or DstackApp contract. The KMS sends the app ID, compose hash, OS image hash and device ID to its auth API before releasing keys; that service’s policy and decision were not captured.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes. The attestation key is vouched for by the Quoting Enclave report, signed by the PCK key that Intel certifies. check.py verifies only the quote signature under its embedded key.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Not for verification: PCK certificates and collateral are served by Intel PCS or a PCCS mirror. This page does not examine access to the hardware.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes, with valid cached collateral: dcap-qvl verifies it offline against a compiled-in Intel root. This page has no collateral, so that step is not rerun.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No. Intel Trust Authority appraisal is optional in Trust Center and only runs with an API key; it is separate from local DCAP verification.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'dstack RA-TLS checks REPORTDATA, replays RTMRs and calls dcap-qvl; the KMS rebuilds boot measurements when image.verify is on and asks its auth API, here Phala’s service rather than DstackKms/DstackApp. Our DstackAdmissionV1 targets the on-chain KMS path and is not applied to this sample.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'TCBInfo and CRLs carry next-update dates and are re-fetched per verification; TCB status can change after Intel advisories. Nothing here shows the status at capture time.'}],
        'commands': ('cd attestation-browsers/intel-tdx\n'
                     'python3 check.py            # stdlib only: page, record re-derivation, dcap decode vs bytes, RTMR3 replay\n'
                     'python3 check.py --crypto   # cryptography: certificates, verify.py, quote signature, negative controls'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Certificate decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Unchanged research-repo verifier (verify.py)', 'path': 'evidence/verify.py'},
                  {'label': 'Boot event digests for RTMR0–2 replay', 'path': F['boot']},
                  {'label': 'Our on-chain-KMS admission adapter (DstackAdmissionV1.sol, not used here)', 'path': 'sources/DstackAdmissionV1.sol.html'},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"Quote SHA-256 {lib.sha256(raw)} · dcap-qvl stdout SHA-256 {lib.sha256((HERE / F['dcap']).read_bytes())}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
