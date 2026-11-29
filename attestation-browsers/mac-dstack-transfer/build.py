#!/usr/bin/env python3
"""Regenerate the Mac-dstack transfer companion page (index.html, decoded/, sources/*.html) from the files here.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure and paper locations from the manuscript in DIR
                                  (needs pdftocairo; the faucet figure is no longer in the draft)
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

LABEL = 'fig:faucet-overview'
CROP = ('-x', '92', '-y', '92', '-W', '1467', '-H', '592')  # pixels at 300 dpi: the figure body above the preview caption
RELATED = [
    {'label': 'macOS App Attest', 'path': '../macos-app-attest/index.html',
     'text': 'Native decoding of a Mac App Attest enrollment and assertion (a different capture from this run).'},
    {'label': 'Intel TDX quote', 'path': '../intel-tdx/index.html',
     'text': 'The TDX quote format behind the dstack platform record (a different CVM from this run).'}]


def resolve_figure(paper, out):
    labels = lib.aux_labels(paper, 'sec:workarounds', 'sec:testnet-faucet')
    if '\\newlabel{' + LABEL + '}' in (paper / lib.AUX).read_text():
        raise ValueError(LABEL + ' is in the manuscript again: restore its figure number and page')
    tex = (paper / 'figures/faucet-overview.tex').read_text()
    caption = re.search(r'\\caption\{(.*)\}\s*\\label\{' + LABEL + r'\}', tex, re.S).group(1).strip()
    # Type 3 fonts render poorly as SVG paths; use a 300 dpi raster crop of the standalone preview
    subprocess.run(['pdftocairo', '-png', '-r', '300', *CROP, '-singlefile', str(paper / 'figures/faucet-overview-preview.pdf'),
                    str(out / 'faucet-overview')], check=True)
    (w, wp), (f, fp) = labels['sec:workarounds'], labels['sec:testnet-faucet']
    return {'number': 'not in the current draft', 'label': LABEL, 'title': 'Faucet contracts and device groups', 'caption': caption,
            'correspondence': ('The current manuscript no longer includes this figure (testnet-faucet.tex dropped it on 2026-09-23); it is '
                               'shown from its maintained standalone source. The outline marks the Mac and TDX columns, the only two '
                               'categories in this 16 September 2026 run. The Silicon Labs and Pixel columns were not part of it. Two '
                               'differences from the figure: the parcel went through the host relay and only its keccak digest was recorded '
                               'on chain (KeyReceipt.envelopeDigest), and the recipient and category checks for a release ran in the '
                               f'holder’s code, not in the registry. Paper text: Section {w} (p. {wp}), “Binding software and releasing '
                               f'secrets”, the “separate, later Mac–dstack run”; Section {f} (p. {fp}) describes the intended faucet.'),
            'highlight': {'x': 1, 'y': 34, 'w': 49, 'h': 53}, 'src': 'figure/faucet-overview.png',
            'manuscript': (f'Figure source: paper/figures/faucet-overview.tex (label {LABEL}, absent from paper/{lib.AUX}, SHA-256 '
                           f'{lib.sha256((paper / lib.AUX).read_bytes())[:16]}…); image: pdftocairo -png -r 300 {" ".join(CROP)} '
                           'of faucet-overview-preview.pdf')}


OBJECTS = [
    ('export', 'Mac holder releases the overall key to dstack', 'interop-mac-export-overall.response.json · Mac run-a · 16 Sep 2026 22:05 UTC',
     ('The operation record the Mac app returned to the host relay, which submitted it to the registry. The Mac checked the recipient’s '
      'fresh check-in before sealing the key. Select a line for its annotation.'), '/parcelHeader/recipientMember',
     [('Response JSON (parcel box omitted)', 'interop-mac-export-overall.response.json')]),
    ('import', 'dstack recipient imports it and proves possession', 'interop-dstack-import-overall.response.json · dstack CVM',
     'The dstack peer checked the donor’s on-chain release, decrypted the parcel, and signed a new context with the recovered key.',
     '/groupSignature', [('Response JSON (parcel box omitted)', 'interop-dstack-import-overall.response.json')]),
    ('receipts', 'Transaction receipts', 'Retained RPC receipts: Base Sepolia registry and adapters; Base mainnet dstack app policy',
     'Receipts saved by the relay at submission. They show the registry’s recorded events; they are not an offline proof of inclusion.',
     '/interop-mac-export-overall/logs/2/envelopeDigest', [(p, p + '.receipt.json') for p in check.SHOWN]),
    ('mac-original', 'Mac enrollment: approved build (run-a)', 'attestation.cbor · App Attest enrollment · macOS 27',
     'The App Attest enrollment from the process that bootstrapped the overall key. The CDHash extension carries the approved build’s code identity.',
     '/authData~layout/extensions/apple_cd_hash_hash_01', [('attestation.cbor', 'run-a/attestation.cbor'), ('enrollment.context', 'run-a/enrollment.context'), ('ready.json', 'run-a/ready.json')]),
    ('policy', 'Policy records', 'mac/dstack policy and category files written at setup',
     'The expected values each category was registered with. The registry stores only the category id, adapter and code hash; it does not read these files.',
     '/mac-policy.json/cdhash', [(n, n) for n in ('mac-policy.json', 'mac-category.json', 'dstack-policy.json', 'dstack-category.json', 'dstack-policy-locked.json')]),
    ('code', 'Deployed contract code: who can change each input', 'Immutables read from retained runtime bytecode',
     'Values fixed at deployment. None of these contracts has an upgrade path; the registry owner can still add and enable other categories.',
     '/MacAppAttestV1/approvedCDHash', [('MacAppAttestV1 runtime', 'MacAppAttestV1.runtime.hex'), ('DstackAdmissionV1 runtime', 'DstackAdmissionV1.runtime.hex')]),
    ('platform', 'dstack CVM launch record (platform API response)', 'dstack-platform-attestation.json · Phala Cloud API, retained 16 Sep 2026',
     ('Where the dstack compose hash is measured. The on-chain adapter never reads this object: it trusts the KMS signature. '
      'The app-compose text is omitted from this copy because its image reference names the author; the RTMR3 event log carries only its hash. '
      'The Intel TDX page under Related pages explains the quote format.'), '/tcb_info/event_log/22/event_payload', [('Platform response JSON', 'dstack-platform-attestation.json')]),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)
    trees = check.trees(HERE)
    notes = lib.annotations(HERE, records)
    objects = []
    for oid, title, subtitle, intro, select, raw in OBJECTS:
        rel = f'decoded/{oid}.txt'
        (HERE / rel).write_text('\n'.join(decode.diag_text(trees[oid])) + '\n')
        objects.append({'id': oid, 'title': title, 'subtitle': subtitle, 'intro': intro, 'select': select, 'tree': trees[oid],
                        'annotations': notes[oid],
                        'decoder': lib.decoder(HERE, rel, 'native macOS adapter cbor_tree + authdata_nodes (macos_decode.py)'
                                               if oid.startswith('mac-') else 'repository decoder decode.py', f'check.trees(HERE)["{oid}"]'),
                        'raw': [lib.raw(HERE, check.ev_path(p), l) for l, p in raw]})
    lib.render({
        'kicker': 'Attestation browser / companion: Mac–dstack key transfer',
        'title': 'Mac–dstack key transfer and recovery · annotated run',
        'lead': ('On 16 September 2026 a Mac App Attest process and a dstack TDX workload each joined a Base Sepolia registry, claimed one '
                 'demo token, and shared one “overall” signing key. After the Mac process was killed, a fresh process recovered the key '
                 'from the surviving dstack holder. This page decodes the transfer and the policy inputs each check used.'),
        'figure': fig,
        'scope': [{'label': 'What this run was',
                   'text': ('One physical Mac running several processes, one dstack CVM, one owner wallet that also sponsored every '
                            'transaction. Two categories, two claims, three committed group keys. No third platform, quorum, threshold '
                            'key, on-chain timeout or epoch reset was exercised.')}],
        'related': RELATED,
        'routes': [
            {'authority': 'manufacturer', 'label': 'Apple · App Attestation CA 1',
             'text': 'MacAppAttestV1 verifies each enrollment certificate under a CA 1 key compiled into the contract. CA 1 → Apple root is checked offline only.'},
            {'authority': 'application', 'label': 'Owner · CDHash, app policy, categories',
             'text': 'The deployer fixed the CDHash and dstack app ID in immutable adapters. The registry owner can add and enable other categories.'},
            {'authority': 'provider', 'label': 'Phala KMS · app-key signature',
             'text': 'DstackAdmissionV1 accepts a key if the KMS root signed it for the app ID. The KMS, not the contract, checks the quote and compose hash.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'For the Mac, yes: Apple’s CA 1 signature on each enrollment certificate, checked on chain. For dstack, the contract sees no Intel signature; it relies on the Phala KMS, which is meant to check the TDX quote.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'App Attest issuance needs Apple’s service and a developer entitlement for this Team ID. The dstack app key comes from Phala’s KMS, which requires a Phala deployment. The registry owner decides which categories exist.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes for the retained signatures, contexts, possession proofs, runtime code and immutables (check.py --crypto). Not for receipt inclusion, the TDX quote signature, or what the KMS checked.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No Apple or Intel service is called per operation. Each check-in needs a fresh App Attest assertion (on device) or a signature by the KMS-issued key (in the CVM).'},
            {'title': '5. Does the application delegate computation?',
             'text': 'Yes. Release and import checks run in the holders’ code, reading chain state through one HTTPS RPC endpoint without a light client. The relay only moves records and pays gas.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'Membership is active for 60 s after each check-in; requests expire within 60 s. App Attest leaf certificates expire (3 days here); the adapter rejects keys after expiry. Group keys live only in process memory.'}],
        'commands': ('cd attestation-browsers/mac-dstack-transfer\n'
                     'python3 check.py            # page consistency, re-decoding, run coherence, archive-inventory match\n'
                     'python3 check.py --crypto   # + unchanged replay.py / replay_dstack.py, contract code, RTMR3/compose hash, negative controls'),
        'files': [{'label': 'README: run, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Unchanged Apple replay (replay.py)', 'path': check.INTEROP + 'replay.py'},
                  {'label': 'Unchanged dstack replay (replay_dstack.py)', 'path': check.INTEROP + 'replay_dstack.py'},
                  {'label': 'restart-recovery.json (driver summary of the recovery)', 'path': check.ev_path('restart-recovery.json')},
                  {'label': 'Modified-build enrollment (never admitted)', 'path': check.ev_path('run-modified/attestation.cbor')},
                  {'label': 'interop-repo archive inventory', 'path': check.TI + 'FILES.sha256.json'},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f'registry {check.REGISTRY} on Base Sepolia · dstack app {check.APP} on Base mainnet',
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
