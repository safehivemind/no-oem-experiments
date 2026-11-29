#!/usr/bin/env python3
"""Check the Mac-dstack transfer companion page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts, re-decoding
                           of every displayed object, run coherence across all retained responses and
                           receipts, archive-inventory match, and that no sealed group key is present.
python3 check.py --crypto  also: the unchanged replay.py and replay_dstack.py, Apple chain/CDHash decisions,
                           pinned Apple CA key, adapter runtime/immutables/source hashes, policy digests,
                           dstack RTMR3 replay and compose-hash binding, and negative controls that must be rejected.
"""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
from eth_abi import encode, decode as abi_decode  # noqa: E402
from eth_utils import keccak  # noqa: E402
import check_page  # noqa: E402
import decode  # noqa: E402

REGISTRY = '0xCea3a2E7cBec98d0f2672E1b885f72B2705a24F6'
APP = '0x2A45F45C1A504d2E5245b8FB322f9Dd718597210'
EV, TI, INTEROP = 'evidence/interop/evidence/', 'evidence/interop-repo/', 'evidence/interop/'
DATA = '../../data/'
# Files byte-identical to the repository's data/ copies are read from there; the replay layout is rebuilt in a temp dir.
IN_DATA = {**{f'{n}.json': f'dstack/historical-20260916/{n}.json' for n in (
    'dstack-platform-attestation', 'dstack-live-admission-check', 'dstack-join.receipt', 'dstack-policy-locked',
    'dstack-peer-info', 'dstack-policy')}}
REPLAY_DATA = {'apple-root.pem': 'macos/apple-app-attestation-root.pem',
               'apple-verifier/verifier/core.py': 'macos/custody/sources/verifier-core.py',
               **{'evidence/' + k: v for k, v in IN_DATA.items()}}
RUNS = ('run-a', 'run-b', 'run-c', 'run-modified')
RUN_FILES = ('attestation.cbor', 'enrollment.context', 'ready.json')
PAIRS = ('mac-join', 'mac-claim', 'mac-bootstrap-category', 'mac-bootstrap-overall', 'mac-a-refresh-category',
         'mac-b-join-category', 'mac-a-export-category', 'mac-b-import-category', 'mac-a-refresh-overall',
         'mac-b-join-overall', 'mac-a-export-overall', 'mac-b-import-overall', 'dstack-join', 'dstack-claim',
         'dstack-bootstrap-category', 'interop-mac-refresh', 'interop-dstack-refresh', 'interop-mac-export-overall',
         'interop-dstack-import-overall', 'restart-old-mac-check', 'restart-dstack-check', 'restart-old-session-envelope',
         'restart-fresh-mac-check', 'restart-dstack-renew', 'restart-dstack-export-overall', 'restart-mac-import-overall',
         'restart-mac-b-renew', 'restart-mac-c-renew', 'restart-mac-b-export-category', 'restart-mac-c-import-category')
ADMIN = ('mac-adapter-exact-deploy', 'mac-adapter-jacobian-deploy', 'dstack-adapter-deploy', 'mac-enroll', 'mac-b-enroll',
         'restart-mac-enroll', 'mac-category-add', 'mac-category-enable', 'registry-unpause', 'dstack-category-add',
         'dstack-category-enable', 'dstack-remove-old-compose', 'dstack-disable-upgrades', 'dstack-renounce-app-policy')
JSONS = ('mac-policy.json', 'mac-category.json', 'dstack-policy.json', 'dstack-category.json', 'dstack-policy-locked.json',
         'dstack-policy-review.json', 'dstack-lock-plan.json', 'dstack-peer-info.json', 'dstack-live-admission-check.json',
         'mac-live-admission-check.json', 'interop-live-flow.json', 'restart-recovery.json', 'validation-summary.json',
         'interop-state.json', 'mac-transfer-results.json', 'mac-live-flow.json', 'mac-modified-rejected.json',
         'interop-cross-category-rejected.json', 'restart-stale-envelope-rejected.json', 'dstack-platform-attestation.json',
         'dstack-app-implementation-source.json', 'dstack-app-policy-events.json')
OTHER = ('MacAppAttestV1.runtime.hex', 'MacAppAttestV1.artifact.json', 'DstackAdmissionV1.runtime.hex',
         'DstackAdmissionV1.artifact.json', 'DstackApp.verified.sol', 'mac-adapter-address.txt', 'dstack-adapter-address.txt')
EVIDENCE = (tuple(f'{r}/{n}' for r in RUNS for n in RUN_FILES) + tuple(p + s for p in PAIRS for s in ('.response.json', '.receipt.json'))
            + tuple(a + '.receipt.json' for a in ADMIN) + JSONS + OTHER)
TEE_INTEROP = ('DemoV1.sol', 'DemoAssetsV1.sol', 'IAdmissionV1.sol', 'DstackAdmissionV1.sol', 'MacAppAttestV1.sol', 'AppleAuthData.sol',
               'AppleLeaf.sol', 'P384.sol', 'StrictDER.sol', 'DemoV1.artifact.json', 'DemoV1.runtime.hex', 'manifest.json', 'FILES.sha256.json')
SHOWN = ('mac-bootstrap-overall', 'mac-claim', 'dstack-claim', 'interop-dstack-refresh', 'interop-mac-export-overall',
         'interop-dstack-import-overall', 'restart-old-session-envelope', 'restart-mac-enroll',
         'restart-mac-import-overall', 'restart-mac-c-import-category', 'mac-category-add', 'dstack-category-add', 'dstack-remove-old-compose',
         'dstack-renounce-app-policy')
IMMUTABLE_NAMES = {'DemoV1': ('owner', 'token', 'receipt'), 'MacAppAttestV1': ('registry', 'appHash', 'approvedCDHash', 'aaguid'),
                   'DstackAdmissionV1': ('kmsRoot', 'appId', 'purposeHash')}
MISSING_NONCES = {4}  # registry nonce 4 was consumed on chain; no response/receipt for it was retained


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(root, name):
    return (root / DATA / IN_DATA[name] if name in IN_DATA else root / EV / name).read_bytes()


def ev_path(name):
    return DATA + IN_DATA[name] if name in IN_DATA else EV + name


def interop_dir(root, dest):
    """The archived interop/ layout that replay.py and replay_dstack.py expect, rebuilt under dest."""
    shutil.copytree(root / INTEROP, dest)
    for rel, src in REPLAY_DATA.items():
        shutil.copyfile(root / DATA / src, dest / rel)
    return dest


def load(root, name):
    return json.loads(read(root, name))


def evidence(root):
    """Everything the coherence and crypto checks read, as parsed objects (mutable copies for controls)."""
    return {'runs': {r: {'ready': load(root, f'{r}/ready.json'), 'context': read(root, f'{r}/enrollment.context'),
                         'cbor': read(root, f'{r}/attestation.cbor')} for r in RUNS},
            'pairs': {p: (load(root, p + '.response.json'), load(root, p + '.receipt.json')) for p in PAIRS},
            'admin': {a: load(root, a + '.receipt.json') for a in ADMIN},
            **{n: load(root, n) for n in JSONS}}


def trees(root):
    rt = lambda n: decode.response_tree(read(root, n + '.response.json'), n + '.response.json')
    abi = json.loads(load(root, 'dstack-app-implementation-source.json')['ABI'])
    files = lambda names: [(n, read(root, n)) for n in names]
    art = lambda n: json.loads(read(root, n + '.artifact.json'))
    return {'export': rt('interop-mac-export-overall'), 'import': rt('interop-dstack-import-overall'),
            'receipts': decode.receipts_tree([(p, read(root, p + '.receipt.json')) for p in SHOWN], abi),
            'recovery': decode.files_tree(files(('interop-live-flow.json', 'restart-recovery.json', 'interop-state.json',
                                                 'validation-summary.json')), 'run records', 'written by the drivers; unsigned'),
            'mac-original': decode.attestation_tree(read(root, 'run-a/attestation.cbor'), 'run-a/attestation.cbor'),
            'mac-modified': decode.attestation_tree(read(root, 'run-modified/attestation.cbor'), 'run-modified/attestation.cbor'),
            'policy': decode.files_tree(files(('mac-policy.json', 'mac-category.json', 'dstack-policy.json', 'dstack-category.json',
                                               'dstack-policy-locked.json')), 'policy records', 'written by the setup scripts; unsigned'),
            'code': decode.immutables_tree([
                ('DemoV1', (root / TI / 'DemoV1.runtime.hex').read_text(), json.loads((root / TI / 'DemoV1.artifact.json').read_text()), IMMUTABLE_NAMES['DemoV1']),
                ('MacAppAttestV1', read(root, 'MacAppAttestV1.runtime.hex').decode(), art('MacAppAttestV1'), IMMUTABLE_NAMES['MacAppAttestV1']),
                ('DstackAdmissionV1', read(root, 'DstackAdmissionV1.runtime.hex').decode(), art('DstackAdmissionV1'), IMMUTABLE_NAMES['DstackAdmissionV1'])]),
            'platform': decode.platform_tree(read(root, 'dstack-platform-attestation.json'), 'dstack-platform-attestation.json'),
            'controls': decode.files_tree(files(('mac-modified-rejected.json', 'interop-cross-category-rejected.json',
                                                 'restart-stale-envelope-rejected.json')), 'rejected operations', 'written by the drivers')}


def validate(root):
    model, summary = check_page.validate(root)
    derived = trees(root)
    for o in model['objects']:
        require(derived[o['id']] == o['tree'], 'Displayed tree differs from re-decoded object: ' + o['id'])
        require((root / o['decoder']['output']).read_text() == '\n'.join(decode.diag_text(derived[o['id']])) + '\n',
                'Decoder output differs from re-decoded object: ' + o['id'])
    for p in PAIRS:
        require('parcel' not in load(root, p + '.response.json'), 'Sealed parcel present: ' + p)
    summary['coherence'] = coherence(evidence(root))
    summary['archive_match'] = archive_match(root, model)
    return model, summary


def archive_match(root, model):
    """Unredacted evidence and pinned sources equal the interop-repo 8b5afc2 archive inventory."""
    inv = json.loads((root / TI / 'FILES.sha256.json').read_text())
    redacted = {Path(r['bundle_path']).name: r for r in json.loads((root / 'evidence/redactions.json').read_text())}
    n = 0
    for name in EVIDENCE:
        key = 'evidence/' + name
        if key not in inv:
            continue
        got = redacted[name]['original_sha256'] if name in redacted else hashlib.sha256(read(root, name)).hexdigest()
        require(got == inv[key], 'Evidence differs from the interop-repo archive inventory: ' + name)
        n += 1
    for rel, key in ((INTEROP + 'replay.py', 'replay.py'), (INTEROP + 'replay_dstack.py', 'replay_dstack.py'),
                     (DATA + REPLAY_DATA['apple-root.pem'], 'apple-root.pem'),
                     (DATA + REPLAY_DATA['apple-verifier/verifier/core.py'], 'apple-verifier/verifier/core.py')):
        require(hashlib.sha256((root / rel).read_bytes()).hexdigest() == inv[key], 'Replay tool differs from archive: ' + rel)
        n += 1
    for name, rec in json.loads((root / 'sources.json').read_text()).items():
        if rec.get('archive_path'):
            require(hashlib.sha256((root / 'sources' / name).read_bytes()).hexdigest() == inv[rec['archive_path']], 'Source differs from archive: ' + name)
            n += 1
    return f'{n} files equal FILES.sha256.json of interop-repo deployments/interop-live-20260916 (8b5afc2); redacted files by their recorded original hash'


# ---- run coherence -------------------------------------------------------------------------

def num(v):
    return int(v, 16) if isinstance(v, str) and v.startswith('0x') else int(v)


def b(v):
    return bytes.fromhex(v[2:] if v.startswith('0x') else v)


def logs(receipt):
    table = decode.event_table()
    out = []
    for log in receipt['logs']:
        name, indexed, names, types = table[(log['topics'][0], len(log['topics']))]
        vals = [abi_decode([t], b(x))[0] for t, x in zip(types[:indexed], log['topics'][1:])]
        vals += list(abi_decode(types[indexed:], b(log['data']))) if types[indexed:] else []
        out.append((name, log['address'].lower(), dict(zip(names, vals))))
    return out


def one(receipt, name, address=REGISTRY):
    found = [a for n, addr, a in logs(receipt) if n == name and addr == address.lower()]
    require(len(found) == 1, f'expected one {name} log in {receipt["transactionHash"]}')
    return found[0]


def context(r):
    fields = (num(r['action']), b(r['category']), r['owner'], r['memberSigner'], b(r['sessionKeyHash']), num(r['nonce']),
              num(r['validUntil']), b(r['scope']), num(r['keyX']), num(r['keyY']), b(r['envelopeDigest']))
    return keccak(encode(['string', 'uint256', 'address', '(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint256,uint256,bytes32)'],
                         ['TEE_INTEROP_DEMO_V1', 84532, REGISTRY, fields]))


def coherence(ev):
    runs, pairs = ev['runs'], ev['pairs']
    owner = ev['interop-state.json']['owner']
    peer = ev['dstack-peer-info.json']
    mc, dc = ev['mac-category.json']['category'], ev['dstack-category.json']['category']
    for r, x in runs.items():
        d = x['ready']
        require(d['registry'] == REGISTRY and d['owner'] == owner, f'{r}: registry/owner')
        require(x['context'] == keccak(b'TEE_INTEROP_ENROLL_V1' + bytes(12) + b(REGISTRY) + bytes(12) + b(owner) + b(d['sessionPublic'])),
                f'{r}: enrollment context does not bind this run\'s session key')
    by_key = {base64.b64decode(x['ready']['keyId']): r for r, x in runs.items()}
    order, member_of = [], {}
    for label, (a, rc) in pairs.items():
        r = a['request']
        require(context(r).hex() == a['context'][2:], f'{label}: context')
        require(keccak(b(a['sessionPublic'])) == b(r['sessionKeyHash']), f'{label}: session key hash')
        require(num(rc['status']) == 1 and rc['to'] == REGISTRY and r['owner'] == owner == rc['from'], f'{label}: receipt status/to/from')
        c = one(rc, 'Checked')
        require((c['member'], c['category'], c['owner'].lower(), c['context'], c['sessionKeyHash']) ==
                (b(a['memberId']), b(r['category']), owner.lower(), b(a['context']), b(r['sessionKeyHash'])), f'{label}: Checked log')
        ts = int(rc['logs'][0]['blockTimestamp'], 16)
        require(ts < num(r['validUntil']) <= ts + 60, f'{label}: deadline window')
        if 'assertion' in a:
            kid = base64.b64decode(a['keyId'])
            run = by_key[kid]
            require(run != 'run-modified' and a['sessionPublic'] == runs[run]['ready']['sessionPublic'], f'{label}: Mac run session')
            require(keccak(b(r['category']) + kid) == b(a['memberId']) and r['memberSigner'] == owner, f'{label}: Mac member id')
            s = one(rc, 'Asserted', ev['mac-category.json']['adapter'])
            require(s['keyId'] == kid and s['context'] == b(a['context']), f'{label}: Asserted log')
        else:
            _, p = abi_decode(['bytes32', '(bytes32,bytes,bytes,bytes,bytes,bytes,string)'], b(a['proof']))
            run = 'dstack'
            require(a['sessionPublic'] == peer['sessionPublic'] and r['memberSigner'] == peer['memberSigner'], f'{label}: dstack peer session/signer')
            require(keccak(p[4]) == b(peer['subject']) and keccak(b(r['category']) + keccak(p[4])) == b(a['memberId']), f'{label}: dstack member id')
        member_of[label] = run
        action = num(r['action'])
        if action == 1:
            cl = one(rc, 'Claimed')
            require(cl['member'] == b(a['memberId']) and cl['recipient'].lower() == owner.lower(), f'{label}: Claimed')
            transfers = [x for n, addr, x in logs(rc) if n == 'Transfer']
            token, nft = [next(x for x in transfers if k in x) for k in ('value', 'tokenId')]
            require(token['value'] == 10**18 and token['to'].lower() == nft['to'].lower() == owner.lower() and nft['tokenId'] == num(a['memberId']), f'{label}: token/NFT')
        if action == 2:
            k = one(rc, 'Bootstrapped')
            require((k['scope'], k['x'], k['y']) == (b(r['scope']), num(r['keyX']), num(r['keyY'])), f'{label}: Bootstrapped')
        if action == 3:
            k = one(rc, 'KeyReceipt')
            require((k['scope'], k['member'], k['envelopeDigest'], k['context']) == (b(r['scope']), b(a['memberId']), b(r['envelopeDigest']), b(a['context'])), f'{label}: KeyReceipt')
            if 'parcelHeader' in a:
                h = a['parcelHeader']
                require(h['senderSessionPublic'] == a['sessionPublic'] or h['recipientSessionPublic'] == a['sessionPublic'], f'{label}: parcel sender/recipient session')
                require(h['scope'] == r['scope'], f'{label}: parcel scope')
        order.append((num(rc['blockNumber']), num(r['nonce']), label))
    order.sort()
    nonces = [n for _, n, _ in order]
    require(nonces == sorted(nonces) and set(nonces) == set(range(max(nonces) + 1)) - MISSING_NONCES, 'registry nonces not consecutive in block order')

    def pa(label):
        return pairs[label][0]

    def transfer(exp, imp, checkin, recipient_run, sender_run):
        e, i = pa(exp), pa(imp)
        h = e['parcelHeader']
        require(h['senderSessionPublic'] == e['sessionPublic'] and member_of[exp] == sender_run, f'{exp}: sender')
        require(h['recipientMember'] == i['memberId'] and h['recipientSessionPublic'] == i['sessionPublic'] and member_of[imp] == recipient_run, f'{exp}->{imp}: recipient')
        require(one(pairs[checkin][1], 'Checked')['sessionKeyHash'] == keccak(b(h['recipientSessionPublic'])) and pa(checkin)['memberId'] == i['memberId'], f'{checkin}: recipient check-in')
        require(e['request']['envelopeDigest'] == i['request']['envelopeDigest'] and e['request']['scope'] == i['request']['scope'], f'{exp}->{imp}: envelope/scope')
        require((num(e['request']['keyX']), num(e['request']['keyY'])) == (num(i['request']['keyX']), num(i['request']['keyY'])), f'{exp}->{imp}: key')
        return num(e['request']['keyX']), num(e['request']['keyY'])

    shared = ev['interop-state.json']['sharedKeys']
    overall = (num(shared['overall']['x']), num(shared['overall']['y']))
    mac_key = (num(shared['mac']['x']), num(shared['mac']['y']))
    require(overall == (num(pa('mac-bootstrap-overall')['request']['keyX']), num(pa('mac-bootstrap-overall')['request']['keyY'])), 'overall key bootstrap')
    require(transfer('interop-mac-export-overall', 'interop-dstack-import-overall', 'interop-dstack-refresh', 'dstack', 'run-a') == overall, 'Mac->dstack overall key')
    require(transfer('restart-dstack-export-overall', 'restart-mac-import-overall', 'restart-fresh-mac-check', 'run-c', 'dstack') == overall, 'dstack->Mac overall key')
    require(transfer('restart-mac-b-export-category', 'restart-mac-c-import-category', 'restart-mac-c-renew', 'run-c', 'run-b') == mac_key, 'Mac category key')
    stale = pa('restart-old-session-envelope')['parcelHeader']
    require(stale['recipientSessionPublic'] == runs['run-a']['ready']['sessionPublic'] != runs['run-c']['ready']['sessionPublic']
            and stale['recipientMember'] == pa('restart-old-mac-check')['memberId'], 'stale envelope addresses the killed run-a session')
    flow, rec = ev['interop-live-flow.json'], ev['restart-recovery.json']
    tx = lambda label: pairs[label][1]['transactionHash']
    require((flow['macExport'], flow['dstackImport'], flow['macCategory'], flow['dstackCategory']) ==
            (tx('interop-mac-export-overall'), tx('interop-dstack-import-overall'), mc, dc), 'interop-live-flow.json transactions')
    cr = rec['categoryRecovery']
    require((rec['freshJoin'], rec['donorExport'], rec['recipientImport'], cr['export'], cr['import']) ==
            (tx('restart-fresh-mac-check'), tx('restart-dstack-export-overall'), tx('restart-mac-import-overall'),
             tx('restart-mac-b-export-category'), tx('restart-mac-c-import-category')), 'restart-recovery.json transactions')
    require(rec['killedRun'] == 'run-a' and rec['newRun'] == 'run-c' and runs['run-a']['ready']['keyId'] != runs['run-c']['ready']['keyId'], 'restart runs')
    for label, run in (('mac-enroll', 'run-a'), ('mac-b-enroll', 'run-b'), ('restart-mac-enroll', 'run-c')):
        e = one(ev['admin'][label], 'Enrolled', ev['mac-category.json']['adapter'])
        require(e['keyId'] == base64.b64decode(runs[run]['ready']['keyId']), f'{label}: enrolled key is {run}')
    for fam in ('mac', 'dstack'):
        cat, pol = ev[f'{fam}-category.json'], ev[f'{fam}-policy.json']
        add = one(ev['admin'][f'{fam}-category-add'], 'CategoryAdded')
        require(add['category'] == b(cat['category']) == keccak(encode(['uint256', 'bytes32', 'bytes32'], [1, add['family'], add['policy']]))
                and add['policy'] == b(cat['policyHash']) and add['adapter'] == cat['adapter'].lower() == pol['adapter'].lower() and add['overallEligible'], f'{fam}: CategoryAdded')
        en = one(ev['admin'][f'{fam}-category-enable'], 'CategoryEnabled')
        require(en['category'] == b(cat['category']) and en['enabled'], f'{fam}: CategoryEnabled')
    lock = [ev['admin'][n] for n in ('dstack-remove-old-compose', 'dstack-disable-upgrades', 'dstack-renounce-app-policy')]
    require(all(x['to'] == APP and num(x['status']) == 1 for x in lock), 'dstack lock receipts')
    require(max(num(x['blockNumber']) for x in lock) < ev['dstack-policy-locked.json']['block'], 'lock block')
    first = min(int(x['logs'][0]['blockTimestamp'], 16) for x in (ev['admin']['dstack-category-enable'],))
    require(max(int(x['logs'][0]['blockTimestamp'], 16) for x in lock) < first, 'dstack category enabled only after the app-policy lock')
    return (f'{len(pairs)} response/receipt pairs: contexts, session hashes, Checked/Asserted/Claimed/Bootstrapped/KeyReceipt logs, '
            f'deadlines, member ids and run/peer identities agree; registry nonces 0..{max(nonces)} consecutive except {sorted(MISSING_NONCES)} (unretained); '
            'three transfers bind parcel recipient, check-in and envelope; flow/recovery records name these receipts; '
            'enrollments, category additions and dstack lock order agree')


# ---- cryptographic checks and negative controls ----------------------------------------------

def cdhash_of(cbor):
    node = decode.attestation_tree(cbor, '')['c'][-1]
    ext = next(c for c in node['c'] if c['p'].endswith('/extensions'))
    return b(next(c for c in ext['c'] if c['k'] == '"apple_cd_hash_hash_01"')['v'][2:-1])


def crypto(root):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    results, controls = {}, {}

    def rejects(fn):
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - any rejection counts; the reason is recorded
            return f'rejected: {type(e).__name__}: {str(e)[:90]}'
        raise AssertionError('negative control was accepted')

    def run(script, where):
        r = subprocess.run([sys.executable, '-B', script], cwd=where, capture_output=True, text=True, timeout=300)
        require(r.returncode == 0, f'{script} exited {r.returncode}: ' + (r.stderr.strip().splitlines() or [''])[-1][:120])
        return r.stdout.strip()

    keep = tempfile.TemporaryDirectory()
    replay = interop_dir(root, Path(keep.name) / 'interop')
    sys.path.insert(0, str(replay / 'apple-verifier'))
    from verifier import core
    results['replay.py (unchanged)'] = run('replay.py', replay)
    results['replay_dstack.py (unchanged)'] = run('replay_dstack.py', replay)
    with tempfile.TemporaryDirectory() as t:
        work = Path(t) / 'interop'
        shutil.copytree(replay, work)
        p = work / 'evidence/interop-mac-export-overall.response.json'
        a = json.loads(p.read_text())
        a['request']['validUntil'] += 1
        p.write_text(json.dumps(a))
        controls['replay.py: export request deadline changed by 1 s'] = rejects(lambda: run('replay.py', work))
        shutil.copytree(replay, work, dirs_exist_ok=True)
        p = work / 'evidence/interop-dstack-import-overall.response.json'
        a = json.loads(p.read_text())
        a['request']['nonce'] += 1
        p.write_text(json.dumps(a))
        controls['replay_dstack.py: import request nonce changed by 1'] = rejects(lambda: run('replay_dstack.py', work))
        shutil.copytree(replay, work, dirs_exist_ok=True)
        p = work / 'evidence/interop-dstack-import-overall.response.json'
        a = json.loads(p.read_text())
        _, parts = abi_decode(['bytes32', '(bytes32,bytes,bytes,bytes,bytes,bytes,string)'], b(a['proof']))
        kms = parts[3]
        a['proof'] = a['proof'].replace(kms.hex(), bytes([kms[0] ^ 1]).hex() + kms[1:].hex())
        p.write_text(json.dumps(a))
        controls['replay_dstack.py: KMS signature byte flipped'] = rejects(lambda: run('replay_dstack.py', work))

    ev = evidence(root)
    policy = ev['mac-policy.json']
    root_pem = (replay / 'apple-root.pem').read_bytes()
    pol = core.Policy(app_id=policy['appId'], environment='production', cdhashes=(b(policy['cdhash']),), require_macos_acl=True)
    at = 1789591200

    def attest(run, p=pol, raw=None):
        x = ev['runs'][run]
        return core.verify_attestation(raw or x['cbor'], x['ready']['keyId'], x['context'], p, root_pem, at_time=at)

    attest('run-a')
    results['mac_original_attestation'] = 'pass: run-a chains to the Apple root and carries the approved CDHash ' + policy['cdhash'][:16] + '…'
    reason = rejects(lambda: attest('run-modified'))
    require('cdhash_policy_failed' in reason, 'modified run rejected for a reason other than CDHash')
    results['mac_modified_attestation'] = f'{reason}; under a policy listing its own CDHash it passes, so the Apple chain, App ID and Mac ACL are valid'
    attest('run-modified', core.Policy(app_id=policy['appId'], environment='production', cdhashes=(cdhash_of(ev['runs']['run-modified']['cbor']),), require_macos_acl=True))
    controls['original attestation under a policy CDHash with one bit changed'] = rejects(
        lambda: attest('run-a', core.Policy(app_id=policy['appId'], environment='production', cdhashes=(bytes([b(policy['cdhash'])[0] ^ 1]) + b(policy['cdhash'])[1:],), require_macos_acl=True)))
    controls['original attestation under another App ID'] = rejects(
        lambda: attest('run-a', core.Policy(app_id='DC9JH5DRMY.dev.dsmack.other', environment='production', cdhashes=pol.cdhashes, require_macos_acl=True)))
    raw = bytearray(ev['runs']['run-a']['cbor'])
    i = bytes(raw).index(b(policy['cdhash']))
    raw[i] ^= 1
    controls['original attestation with one authData CDHash byte flipped (policy allows that value)'] = rejects(
        lambda: attest('run-a', core.Policy(app_id=policy['appId'], environment='production', cdhashes=(bytes(raw[i:i + 32]),), require_macos_acl=True), bytes(raw)))

    # Apple App Attestation CA 1 key pinned as constants in MacAppAttestV1.enroll
    src = (root / 'sources/MacAppAttestV1.sol').read_text()
    consts = re.search(r'P384\.verify\(\s*0x([0-9a-f]{32}),\s*0x([0-9a-f]{64}),\s*0x([0-9a-f]{32}),\s*0x([0-9a-f]{64}),', src).groups()
    issuer_hash = re.search(r'AppleLeaf\.parse\(cert,0x([0-9a-f]{64})', src).group(1)
    ca1 = x509.load_der_x509_certificate(core.decode(ev['runs']['run-a']['cbor'])['attStmt']['x5c'][1])

    def pin_ok(c, issuer):
        n = ca1.public_key().public_numbers()
        require(n.x.to_bytes(48, 'big').hex() == c[0] + c[1] and n.y.to_bytes(48, 'big').hex() == c[2] + c[3], 'pinned CA key differs from x5c[1]')
        require(keccak(ca1.subject.public_bytes()).hex() == issuer, 'pinned issuer-name hash differs from x5c[1] subject')
        require(hashlib.sha256(ca1.public_bytes(serialization.Encoding.DER)).hexdigest() == policy['intermediateSHA256'], 'mac-policy intermediateSHA256')
    pin_ok(consts, issuer_hash)
    core.verify_chain(core.decode(ev['runs']['run-a']['cbor'])['attStmt']['x5c'], root_pem, at_time=at)
    results['apple_ca_pin'] = (f'pass: MacAppAttestV1 P-384 constants equal the public key of x5c[1] ({ca1.subject.rfc4514_string()}), '
                               'issuer-name hash equals its subject DER keccak; its SHA-256 equals mac-policy intermediateSHA256; x5c chains to the Apple root offline')
    controls['pinned CA1 x-coordinate with one hex digit changed'] = rejects(lambda: pin_ok((consts[0][:-1] + ('0' if consts[0][-1] != '0' else '1'),) + consts[1:], issuer_hash))

    # Deployed runtime code, immutables, compiler metadata, and policy digests
    arts = {'DemoV1': (json.loads((root / TI / 'DemoV1.artifact.json').read_text()), (root / TI / 'DemoV1.runtime.hex').read_text()),
            'MacAppAttestV1': (json.loads(read(root, 'MacAppAttestV1.artifact.json')), read(root, 'MacAppAttestV1.runtime.hex').decode()),
            'DstackAdmissionV1': (json.loads(read(root, 'DstackAdmissionV1.artifact.json')), read(root, 'DstackAdmissionV1.runtime.hex').decode())}
    manifest = json.loads((root / TI / 'manifest.json').read_text())['contracts']['DemoV1']
    dp = ev['dstack-policy.json']
    require(manifest['immutableValues']['5207'][26:] == ev['interop-state.json']['owner'][2:].lower(), 'registry owner immutable')
    expect = {'DemoV1': (manifest['runtimeKeccak256'], [b(v) for _, v in sorted(manifest['immutableValues'].items())]),
              'MacAppAttestV1': ('0x' + policy['adapterRuntimeKeccak'], [bytes(12) + b(REGISTRY), hashlib.sha256(policy['appId'].encode()).digest(), b(policy['cdhash']), b(policy['aaguid']) + bytes(16)]),
              'DstackAdmissionV1': (dp['runtimeKeccak'], [bytes(12) + b(dp['kmsRoot']), b(dp['appId']) + bytes(12), keccak(dp['purpose'].encode())])}

    def code_ok(name, art, runtime, want):
        code, values = decode.immutables(runtime, art)
        require('0x' + keccak(code).hex() == want[0], f'{name}: runtime keccak differs from the recorded policy value')
        require([v for _, v in values] == want[1], f'{name}: immutables differ from policy values')
        compiled = bytearray(b(art['deployedBytecode']['object']))
        for refs in art['deployedBytecode']['immutableReferences'].values():
            for r in refs:
                compiled[r['start']:r['start'] + r['length']] = code[r['start']:r['start'] + r['length']]
        require(bytes(compiled) == code, f'{name}: runtime differs from the compiled artifact outside immutable slots')
        for path, s in json.loads(art['rawMetadata'])['sources'].items():
            if not path.startswith('contracts/demo/'):
                continue  # OpenZeppelin library sources are not included
            f = root / 'sources' / Path(path).name
            require(f.is_file() and '0x' + keccak(f.read_bytes()).hex() == s['keccak256'], f'{name}: source {path} differs from compiler metadata')
    for name, (art, runtime) in arts.items():
        code_ok(name, art, runtime, expect[name])
    adds = {f: one(ev['admin'][f + '-category-add'], 'CategoryAdded')['codeHash'] for f in ('mac', 'dstack')}
    require('0x' + adds['mac'].hex() == expect['MacAppAttestV1'][0] and '0x' + adds['dstack'].hex() == expect['DstackAdmissionV1'][0], 'CategoryAdded codeHash')
    results['contract_code'] = ('pass: DemoV1, MacAppAttestV1 and DstackAdmissionV1 retained runtimes equal their compiled artifacts outside immutable slots; '
                                'immutables equal the policy values (registry owner, App ID hash, CDHash, AAGUID, KMS root, app ID, purpose); '
                                'compiler-metadata source keccaks equal the pinned sources; CategoryAdded codeHash equals the adapter runtime keccak')
    mac_art, mac_rt = arts['MacAppAttestV1']
    flipped = mac_rt[:100] + ('0' if mac_rt[100] != '0' else '1') + mac_rt[101:]
    controls['MacAppAttestV1 runtime with one hex digit changed'] = rejects(lambda: code_ok('MacAppAttestV1', mac_art, flipped, expect['MacAppAttestV1']))
    other_cd = (expect['MacAppAttestV1'][0], expect['MacAppAttestV1'][1][:2] + [bytes([expect['MacAppAttestV1'][1][2][0] ^ 1]) + expect['MacAppAttestV1'][1][2][1:]] + expect['MacAppAttestV1'][1][3:])
    controls['MacAppAttestV1 expected CDHash immutable altered'] = rejects(lambda: code_ok('MacAppAttestV1', mac_art, mac_rt, other_cd))
    d_art, d_rt = arts['DstackAdmissionV1']
    other_root = (expect['DstackAdmissionV1'][0], [bytes(12) + b('0x' + '11' * 20)] + expect['DstackAdmissionV1'][1][1:])
    controls['DstackAdmissionV1 expected KMS root substituted'] = rejects(lambda: code_ok('DstackAdmissionV1', d_art, d_rt, other_root))
    with tempfile.TemporaryDirectory() as t:
        alt = Path(t)
        shutil.copytree(root / 'sources', alt / 'sources')
        s = alt / 'sources/AppleAuthData.sol'
        s.write_text(s.read_text().replace('"current CDHash"', '"current CDHash "'))
        controls['AppleAuthData.sol with one character changed vs compiler metadata'] = rejects(
            lambda: [require('0x' + keccak((alt / 'sources' / Path(p).name).read_bytes()).hex() == x['keccak256'], 'metadata source keccak')
                     for p, x in json.loads(mac_art['rawMetadata'])['sources'].items() if p.startswith('contracts/demo/')])

    def policy_hash_ok(pol_json, cat):
        require(keccak(json.dumps(pol_json, sort_keys=True, separators=(',', ':')).encode()).hex() == cat['policyHash'][2:], 'policy digest')
    for fam in ('mac', 'dstack'):
        policy_hash_ok(ev[f'{fam}-policy.json'], ev[f'{fam}-category.json'])
    results['policy_digests'] = 'pass: each category policyHash = keccak256 of its canonical policy JSON (a label; the contract does not interpret it)'
    controls['mac-policy.json with custody text changed vs category policyHash'] = rejects(
        lambda: policy_hash_ok(dict(policy, custody=policy['custody'] + '.'), ev['mac-category.json']))

    # dstack measured launch in the platform response (quote signature not checked; compose text omitted)
    plat = ev['dstack-platform-attestation.json']

    def launch_ok(plat):
        t = plat['tcb_info']
        require('app_compose' not in t and 'compose_file' not in plat, 'compose text present (omitted for anonymous review)')
        h = dp['composeHash']
        acc = bytes(48)
        for e in (x for x in t['event_log'] if x['imr'] == 3):
            d = hashlib.sha384(e['event_type'].to_bytes(4, 'little') + b':' + e['event'].encode() + b':' + bytes.fromhex(e['event_payload'])).hexdigest()
            require(d == e['digest'], 'RTMR3 event digest: ' + e['event'])
            acc = hashlib.sha384(acc + bytes.fromhex(d)).digest()
            if e['event'] == 'compose-hash':
                require(e['event_payload'] == h, 'compose-hash event payload')
            if e['event'] == 'app-id':
                require(e['event_payload'] == dp['appId'][2:], 'app-id event payload')
        q = decode.quote_fields(plat['app_certificates'][0]['quote'])
        require(acc.hex() == t['rtmr3'] == q['rtmr3'].hex(), 'RTMR3 replay differs from tcb_info/quote')
        require(q['mr_config_id'].hex() == '01' + h + '00' * 15, 'quote mr_config_id does not carry the compose hash')
    launch_ok(plat)
    results['dstack_launch_inputs'] = ('pass: all RTMR3 event digests recompute; replay equals tcb_info.rtmr3 and the quote body; the compose-hash event '
                                       'and quote mr_config_id = 0x01||policy compose hash. NOT re-runnable here: compose text -> compose hash (the '
                                       'app-compose text is omitted because it names the author). Quote signature, Intel collateral and TCB status NOT checked')
    alt = copy.deepcopy(plat)
    e = next(x for x in alt['tcb_info']['event_log'] if x['event'] == 'compose-hash')
    e['event_payload'] = e['event_payload'][:-1] + ('0' if e['event_payload'][-1] != '0' else '1')
    controls['RTMR3 compose-hash event payload changed'] = rejects(lambda: launch_ok(alt))

    # Assertion and group-key possession for the displayed transfer, with substitutions
    exp, imp = ev['pairs']['interop-mac-export-overall'][0], ev['pairs']['interop-dstack-import-overall'][0]
    run_a = attest('run-a')
    ctx = b(exp['context'])
    core.verify_assertion(base64.b64decode(exp['assertion']), ctx, run_a['public_key'], 0, pol)
    controls['export assertion checked against a context with one byte changed'] = rejects(
        lambda: core.verify_assertion(base64.b64decode(exp['assertion']), bytes([ctx[0] ^ 1]) + ctx[1:], run_a['public_key'], 0, pol))
    controls['export assertion checked under the run-c App Attest key'] = rejects(
        lambda: core.verify_assertion(base64.b64decode(exp['assertion']), ctx, attest('run-c')['public_key'], 0, pol))

    def group_ok(a, x, y):
        sig = b(a['groupSignature'])
        key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        key.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), b(a['context']), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    shared = ev['interop-state.json']['sharedKeys']
    for a in (exp, imp):
        group_ok(a, num(shared['overall']['x']), num(shared['overall']['y']))
    results['transfer_possession'] = 'pass: export assertion verifies under run-a key with the recomputed context; both export and import group signatures verify under the committed overall key'
    controls['dstack import possession proof checked under the dstack category key'] = rejects(lambda: group_ok(imp, num(shared['dstack']['x']), num(shared['dstack']['y'])))

    # Coherence predicates reject altered records
    def mutate(fn):
        e = copy.deepcopy(ev)
        fn(e)
        return lambda: coherence(e)
    controls['coherence: export parcel recipient member replaced by run-c member'] = rejects(mutate(
        lambda e: e['pairs']['interop-mac-export-overall'][0]['parcelHeader'].__setitem__('recipientMember', e['pairs']['restart-mac-import-overall'][0]['memberId'])))
    controls['coherence: interop-live-flow macExport set to the category-export hash'] = rejects(mutate(
        lambda e: e['interop-live-flow.json'].__setitem__('macExport', e['pairs']['mac-a-export-category'][1]['transactionHash'])))
    controls['coherence: recipient check-in session hash altered in its receipt log'] = rejects(mutate(
        lambda e: e['pairs']['interop-dstack-refresh'][1]['logs'][-1].__setitem__('data', e['pairs']['interop-dstack-refresh'][1]['logs'][-1]['data'][:-1] + '0')))
    controls['coherence: run-c enrollment context from run-a'] = rejects(mutate(
        lambda e: e['runs']['run-c'].__setitem__('context', e['runs']['run-a']['context'])))
    controls['coherence: one response dropped (nonce gap)'] = rejects(mutate(lambda e: e['pairs'].pop('restart-dstack-renew')))
    return {'checks': results, 'negative_controls': controls,
            'not_checked': ['TDX quote signature, Intel collateral, TCB status (see the Intel canonical-v7 page for a quote appraisal of a different CVM)',
                            'Phala KMS: whether it verified this CVM quote and the DstackApp/KMS-manager policy before issuing the app key',
                            'consensus inclusion or finality of any receipt: receipts are retained RPC observations',
                            'parcel ciphertext vs envelopeDigest: the sealed group-key bytes are omitted (checked on the originals at the original bundle build)',
                            'current state of any contract (no network)',
                            'the signed Mac app binary vs approved CDHash: checked at the original bundle build on the retained app, which is not included (author identity)',
                            'reproducible build of the Mac app or the dstack container image from source',
                            'dstack app-compose text -> compose hash, and which image digest and pre-launch script it names: the text is omitted '
                            '(its image reference names the author); original record SHA-256 in evidence/redactions.json',
                            'OpenZeppelin library sources named in DemoV1/DemoAssetsV1 compiler metadata (not included)',
                            'registry nonce 4: consumed on chain, no retained response or receipt']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    _, summary = validate(HERE)
    if args.crypto:
        summary['crypto'] = crypto(HERE)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
