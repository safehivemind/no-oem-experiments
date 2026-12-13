#!/usr/bin/env python3
"""Regenerate the Pixel measured-loader page (index.html, decoded/, sources/*.html) from the files here.

Needs ../pixel6a (its decode.py and check.py are imported; its avbtool and owner key are read).
python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR
"""
import argparse
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402  (puts ../pixel6a on sys.path and loads its check.py as pixel6a_check)
import decode  # noqa: E402  (../pixel6a/decode.py)
import lib  # noqa: E402
import loader_decode  # noqa: E402

F = check.FILES
FIG = 'figures/attestation-schematics/pixel-key-attestation.svg'
TEX = 'reference-scaffold-2026-09-22/exposition-pixel.tex'
LABEL = 'fig:pixel-attestation-paths'


def resolve_figure(paper, out):
    caption = lib.tex_caption((paper / TEX).read_text(), LABEL).replace('\\texttt{PLAY\\_RECOGNIZED}', 'PLAY_RECOGNIZED')
    if '\\' in caption:
        raise ValueError('Unhandled TeX in caption: ' + caption)
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'pixel-key-attestation.svg').write_bytes((paper / FIG).read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'Two Pixel-accessible interfaces (left panel)', 'caption': caption,
            'correspondence': ('Shown: the left panel, “Pixel 6a · Android Key Attestation”, unchanged. Both runs below use this path; '
                               'the paper’s loader passage (workarounds.tex, “Binding software and releasing secrets”) has no figure '
                               'of its own. The loader adds a step the panel does not draw: an app computes a workload hash and puts '
                               'it in the challenge. The figure’s right panel (Play Integrity) is not used here.'),
            'src': 'figure/pixel-key-attestation.svg',
            'manuscript': (f'Manuscript source: paper/{TEX} and paper/{FIG}, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def chain_object(key, rel):
    ders = decode.pem_ders((HERE / F[key]).read_text())
    texts = []
    for d in ders:
        pem = b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(d) + b'-----END CERTIFICATE-----\n'
        texts.append(subprocess.run(['openssl', 'x509', '-text', '-noout', '-certopt', 'ext_dump'], input=pem,
                                    capture_output=True, check=True).stdout.decode())
    kd = decode.keydesc_tree(decode.leaf_extension(ders[0]), decode.ext_node_path(0))
    (HERE / rel).write_text('\f\n'.join(texts + ['\n'.join(decode.diag_text({'p': '', 'o': 'SEQUENCE {', 'e': '}', 'c': kd})) + '\n']))
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    return lib.decoder(HERE, rel, f'openssl x509 -text -certopt ext_dump ({version}) + KeyDescription · Pixel 6a repository decoder ../pixel6a/decode.py',
                       'openssl x509 -in <cert> -text -noout -certopt ext_dump; decode.keydesc_tree(extnValue)')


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
    src_raw = lambda name: lib.raw(HERE, 'sources/' + name, name)

    texts = check.texts(HERE)
    trees, dec = {}, {}
    (HERE / F['a_chain']).write_text(check.resolve_record(HERE, 0)['chain_pem'])
    dec['chain-a'] = chain_object('a_chain', 'decoded/run-a-chain.txt')
    trees['chain-a'] = check.chain_tree(HERE, dec['chain-a']['output'], 'a_chain')
    trees['resolve-0'] = loader_decode.resolve_tree(check.rpc(HERE, 'a_tx0'), check.rpc(HERE, 'a_rc0'))
    dec['resolve-0'] = text_object(trees['resolve-0'], 'decoded/auction0-resolve.txt',
                                   'JSON-RPC fields + strict ABI decode of resolve(uint256,uint256,uint256,bytes) + JSON record · loader_decode.resolve_tree',
                                   'loader_decode.resolve_tree(eth_getTransactionByHash result, eth_getTransactionReceipt result)  # auction #0')
    trees['workload'] = loader_decode.workload_tree('workloads/auction/auction.js', (HERE / F['workload']).read_bytes(), check.nonce(HERE))
    dec['workload'] = text_object(trees['workload'], 'decoded/workload.txt', 'SHA-256 of the file · loader_decode.workload_tree',
                                  'loader_decode.workload_tree(auction.js, AUCTION_NONCE)')
    trees['image-a'] = loader_decode.record_tree(texts, loader_decode.IMAGE_A_ROWS,
                                                 'repository record: values quoted from pixel-workspace/repro/MANIFEST.md; image not retained here')
    dec['image-a'] = text_object(trees['image-a'], 'decoded/image-a-record.txt', 'Repository record · loader_decode.record_tree',
                                 'loader_decode.record_tree(sources/repro-MANIFEST.md)')
    dec['img-chain'] = chain_object('img_chain', 'decoded/img-chain.txt')
    trees['img-chain'] = check.chain_tree(HERE, dec['img-chain']['output'], 'img_chain')
    (HERE / 'decoded/vbmeta-v7.avbtool.txt').write_text(check.avbtool_text(HERE))
    trees['vbmeta-b'] = check.pixel6a_check.vbmeta_tree(check.avbtool_text(HERE))
    dec['vbmeta-b'] = lib.decoder(HERE, 'decoded/vbmeta-v7.avbtool.txt', 'AOSP avbtool (unchanged): info_image, then calculate_vbmeta_digest',
                                  f'python3 {F["avbtool"]} info_image --image {F["vbmeta"]}; ... calculate_vbmeta_digest --hash_algorithm sha256')
    raws = {'chain-a': [raw('chain_pem from auction #0 calldata', 'a_chain'), raw('auction #0 transaction (RPC response)', 'a_tx0')],
            'resolve-0': [raw('auction #0 transaction', 'a_tx0'), raw('auction #0 receipt', 'a_rc0'), raw('auction #0 block', 'a_blk0'),
                          raw('fetch log (RPC URLs, times)', 'a_fetch')],
            'workload': [raw('auction.js', 'workload')],
            'image-a': [src_raw('repro-MANIFEST.md')],
            'img-chain': [raw('img_chain.pem', 'img_chain'), raw('build-facts.txt', 'build_facts'), raw('attestation.json (node↔image link)', 'attestation')],
            'vbmeta-b': [raw('vbmeta-v7.img', 'vbmeta'), raw('avb_pkmd.bin', 'pkmd')]}
    notes = lib.annotations(HERE, records)

    X = decode.ext_node_path(0)
    tx0 = check.rpc(HERE, 'a_tx0')
    when0 = datetime.fromtimestamp(int(tx0['blockTimestamp'], 16), timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    fetched = json.loads((HERE / F['a_fetch']).read_text())
    R = '/' + loader_decode.RESOLVE
    objects = [
        dict(id='chain-a', title='Run A · auction #0 key chain, recovered from Base Sepolia',
             subtitle=f"chain_pem from SealedBidAuction.resolve calldata · tx {tx0['hash'][:10]}…, block {int(tx0['blockNumber'], 16)}, {when0}",
             intro=('The certificate chain the loader returned for the auction workload key, as the console bridge submitted it '
                    'on-chain. It chains to Google’s root key. Its rootOfTrust names the kiosk image fa7ba3c6…, and its challenge '
                    'is SHA-256(auction.js) followed by 07. Besides the package name and signing-certificate digest that Android '
                    'reports, nothing in it names the loader.')),
        dict(id='resolve-0', title='Run A · auction #0 resolve transaction',
             subtitle=f"Transaction and receipt from {fetched[0]['rpc']}, block from {fetched[-1]['rpc']} · fetched {fetched[0]['fetched_at'][:10]}",
             intro=('The source of the chain above. The calldata of resolve(id, winner, price, record) carries the loader’s JSON '
                    'record: workload id, nonce, bid bundle, result, transcript signature and chain_pem. The contract at this '
                    'address (source at cbcb126) stores the record and checks only that winner indexes a bid. check.py recomputes '
                    'the transaction hash from these fields, so the record is the one the hash commits to.')),
        dict(id='workload', title='Run A · workload bytes and the challenge the loader builds',
             subtitle='workloads/auction/auction.js · hashed here and compared with the recovered certificate',
             intro=('The loader hashes the JavaScript file it was handed and asks StrongBox for a key whose attestation challenge '
                    'is that hash followed by a nonce; for the auction the caller passed the constant nonce 07. The file in the '
                    'repository today hashes to the prefix of the recovered challenge. That shows the verifier holds the same '
                    'bytes, not that the phone ran them.')),
        dict(id='image-a', title='Run A · what the boot digest fa7ba3c6… names',
             subtitle='Kiosk image code-identity manifest (pixel-workspace/repro/MANIFEST.md) · the image itself is not retained',
             intro=('The recovered certificate carries this image’s digest in rootOfTrust. The manifest lists what the digest '
                    'covers: one app in /system/priv-app, com.edgetee.attest. The loader is not in the image. It was installed '
                    'with adb into /data/app afterwards, which no boot digest covers.')),
        dict(id='img-chain', title='Run B · per-image key chain from the measured supervisor',
             subtitle='img_chain.pem · capture cap-1789936300869, 2026-09-20, Pixel 6a on owner-signed image v7 (a51e0cd9…)',
             intro=('A separate, later run. Here the app is the supervisor, installed in /system/priv-app by the owner-signed '
                    'OS image, so the boot digest covers it. The supervisor mints this StrongBox key under the running image; '
                    'its rootOfTrust names that image. No workload or module hash appears anywhere in this run.')),
        dict(id='vbmeta-b', title='Run B · owner-signed vbmeta of image v7',
             subtitle='Reference input for verifiedBootHash · extracted from edgetee-ota-v7.zip on 2026-09-23',
             intro=('The top-level AVB metadata of v7. Its SHA-256 over the header, authentication and auxiliary blocks '
                    '(6208 bytes) is the VBMeta digest. The system partition that holds the supervisor APK is named by a '
                    'hashtree descriptor; the partition image itself was not extracted.')),
    ]
    select = {'chain-a': X + '/hardwareEnforced/rootOfTrust/verifiedBootHash', 'resolve-0': R + '/record/chain_pem',
              'workload': '/sha256', 'image-a': '/system_contains',
              'img-chain': X + '/hardwareEnforced/rootOfTrust/verifiedBootHash', 'vbmeta-b': '/calculate_vbmeta_digest'}
    for o in objects:
        o.update(decoder=dec[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / Google Pixel 6a · measured loader companion',
        'title': 'Pixel measured loader · two runs, kept apart',
        'lead': ('A loader app can hash later code and put that hash in a Key Attestation challenge. The hash then means '
                 'something only if the loader itself is named by hardware-rooted evidence. In the run the 2026-09-22 manuscript reported (Run A; the passage is commented out of the full version), '
                 'the loader was sideloaded. Its certificate chain, recovered here from the auction contract’s calldata on Base '
                 'Sepolia, chains to Google and carries the workload hash, but its boot digest names the kiosk image, not the '
                 'loader. A later, separate run (Run B) shows the other half: an app inside the owner-signed image, named by the '
                 'boot digest, but running no workload.'),
        'figure': fig,
        'related': [{'label': 'Pixel 6a Key Attestation page', 'path': '../pixel6a/index.html',
                     'text': 'Annotates every Key Attestation field; its chain is byte-identical to Run B’s node chain.'}],
        'scope': [{'label': 'Two runs, consistent with one phone',
                   'text': ('Run A: July 2026, image fa7ba3c6…, app com.edgetee.loader, per-workload key. Run B: 2026-09-20, image '
                            'a51e0cd9…, app com.edgetee.supervisor in /system, per-image key. Both chains pass through the same '
                            'StrongBox intermediate certificate and name the same owner AVB key, which is consistent with one phone; '
                            'that the intermediate key is unique to one device is not shown.')}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Google · StrongBox key endorsement',
             'text': 'Run A (auction #0) and Run B: chains checked offline to the published Google root key. verify_workload.py, which the bridge ran, never checks the root.'},
            {'authority': 'reconstructed', 'label': 'Owner image · digest recomputed',
             'text': 'Run B: a51e0cd9… = SHA-256 of the owner-signed v7 vbmeta, recomputed here. Run A: fa7ba3c6… recomputed on 2026-07-24 per the manifest, compared here only as a recorded value.'},
            {'authority': 'application', 'label': 'App code · workload and signer choice',
             'text': 'Run A: the workload hash is computed by unmeasured loader code; the auction chose auction.js. Run B: app named by package and one-shot signer.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes, to show the key is in StrongBox and rootOfTrust came from the bootloader. It does not identify the loader in Run A.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'No Google account or service is involved. The owner key needs an unlockable Pixel; the loader needs only adb install.'},
            {'title': '3. Can a verifier check it locally?',
             'text': ('Yes for the certificates, once the calldata is in hand: check.py --crypto does it offline. Getting the calldata '
                      'needs a Base Sepolia RPC that still serves these transactions; the default endpoint had pruned their blocks.')},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No. Each workload run makes a new or reused Keystore key locally; nothing is sent to Google.'},
            {'title': '5. Does the application delegate computation?',
             'text': ('Run A’s console bridge re-ran verify_workload.py and compared the transcript with on-chain auction data. The '
                      'contract at cbcb126 stores the record without checking it.')},
            {'title': '6. What expires or needs renewal?',
             'text': ('The self-signed root certificate in Run A’s chain expired on 2026-05-24, two months before the run; the key it '
                      'carries is the one Google republished in a certificate valid to 2042, which is what check.py pins.')}],
        'commands': ('cd attestation-browsers/pixel-loader\n'
                     'python3 check.py            # page consistency, re-decoding, avbtool re-run (stdlib)\n'
                     'python3 check.py --crypto   # Run A tx/calldata/chain/log; Run B chains/vbmeta/link/head; negative controls'),
        'files': [{'label': 'README: runs, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Loader-record decoder (loader_decode.py)', 'path': 'loader_decode.py'},
                  {'label': 'Run A auction #2 transaction (same key as #0)', 'path': F['a_tx2']},
                  {'label': 'Run A session-log excerpt (2 fields: auction #0 verify)', 'path': F['a_log']},
                  {'label': 'Run A verifier: verify_workload.py (unchanged)', 'path': F['verify_workload']},
                  {'label': 'Run B capture transcript', 'path': F['transcript']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"auction #0 resolve {tx0['hash']} · img_chain.pem SHA-256 {lib.sha256((HERE / F['img_chain']).read_bytes())[:16]}…",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
