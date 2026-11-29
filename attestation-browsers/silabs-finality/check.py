#!/usr/bin/env python3
"""Check the SiMG301 finality-receipt page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           re-decoding of every displayed object, private-key scan of this directory.
python3 check.py --crypto  also: the unchanged verify_receipt.py and test_receipt.py, device-key
                           binding to the native SiMG301 page, ARoT and checkpoint against the signed
                           image, run coherence, SSZ replay of the live update's Merkle proofs,
                           the Helios cross-check, and negative controls that must be rejected.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(HERE / 'evidence/host')]
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_file_location('simg301_decode', HERE.parent / 'silabs-simg301' / 'decode.py')
sys.modules['simg301_decode'] = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sys.modules['simg301_decode'])
import check_page  # noqa: E402
import decode  # noqa: E402

L, S, DATA = 'evidence/', '../../data/silabs/identity/', '../../data/silabs/finality/'
UPDATE = 'feb21060cb6335e22096607fe7a86984fa660edb69c8d5c3a8dba12f5a4948c5'
FILES = {'record': DATA + 'follow/receipt.json', 'verified': DATA + 'receipt-verified.json',
         'negative': DATA + 'receipt-negative.json', 'updates': L + 'run/updates.json',
         'update': L + f'run/{UPDATE}.json', 'update_bin': L + f'run/{UPDATE}.bin', 'run_sha': L + 'run/SHA256.json',
         'config': L + 'checkpoint/consensus-config.json', 'bootstrap': L + 'checkpoint/consensus-bootstrap.json',
         'network_h': L + 'checkpoint/network.h', 'helios': DATA + 'helios-live-reference.json',
         'image': L + 'image/light_client_signed.s37', 'verify_receipt': L + 'host/verify_receipt.py',
         'test_receipt': L + 'tests/test_receipt.py', 'owner': L + 'secureboot_20a716fffeb31dae_pub.pem',
         'native_iat': S + 'token-iat-AROT.hex'}
CHAIN = [S + 'se.pem', S + 'batch.pem', S + 'factory-prod.pem', S + 'device-root-prod.pem']
RUN_FILES = {'record': 'follow/receipt.json', 'verified': 'receipt-verified.json', 'negative': 'receipt-negative.json',
             'updates': 'follow/updates.json', 'update': f'follow/{UPDATE}.json', 'update_bin': f'follow/{UPDATE}.bin',
             'config': 'inputs/consensus-config.json', 'bootstrap': 'inputs/consensus-bootstrap.json',
             'network_h': 'inputs/network.h', 'helios': 'helios-live-reference.json'}


def read(root, key):
    return (root / FILES[key]).read_bytes()


def load(root, key):
    return json.loads(read(root, key))


def record_bytes(root):
    r = load(root, 'record')
    return bytes.fromhex(r['receipt_hex']), bytes.fromhex(r['token_hex'])


def network_h(root):
    arrays = re.findall(r'\{((?:0x[0-9a-f]{2},?){32})\}', read(root, 'network_h').decode())
    if len(arrays) != 2:
        raise ValueError('network.h does not hold exactly two 32-byte arrays')
    return [bytes(int(x, 16) for x in a.split(',')) for a in arrays]


def trees(root):
    receipt, token = record_bytes(root)
    checkpoint, genesis = network_h(root)
    return {'receipt': decode.receipt_tree(receipt), 'iat': decode.token_tree(token),
            'record': decode.json_tree(read(root, 'record'), 'receipt.json'),
            'update': decode.json_tree(read(root, 'update'), Path(FILES['update']).name),
            'checkpoint': decode.json_tree(read(root, 'config'), 'consensus-config.json'),
            'image': decode.image_tree(read(root, 'image'), Path(FILES['image']).name, checkpoint, genesis),
            'device': decode.device_tree((root / CHAIN[0]).read_bytes(), [(Path(p).name, (root / p).read_bytes()) for p in CHAIN],
                                         bytes.fromhex(read(root, 'native_iat').decode().strip())),
            'verified': decode.json_tree(read(root, 'verified'), 'receipt-verified.json'),
            'negative': decode.json_tree(read(root, 'negative'), 'receipt-negative.json')}


def validate(root):
    model, summary = check_page.validate(root)
    derived = trees(root)
    for o in model['objects']:
        if derived[o['id']] != o['tree']:
            raise ValueError('Displayed tree differs from re-decoded object: ' + o['id'])
        if (root / o['decoder']['output']).read_text() != '\n'.join(decode.diag_text(derived[o['id']])) + '\n':
            raise ValueError('Decoder output differs from re-decoded object: ' + o['id'])
    return model, summary


# SSZ helpers as in light-client/host/fetch.py and pack.py.
def h(b):
    return hashlib.sha256(b).digest()


def hx(s):
    return bytes.fromhex(s.removeprefix('0x'))


def u64(n):
    return int(n).to_bytes(8, 'little')


def merkle(leaves):
    v = list(leaves) + [bytes(32)] * ((1 << (len(leaves) - 1).bit_length()) - len(leaves))
    while len(v) > 1:
        v = [h(v[i] + v[i + 1]) for i in range(0, len(v), 2)]
    return v[0]


def beacon_bytes(b):
    return u64(b['slot']) + u64(b['proposer_index']) + hx(b['parent_root']) + hx(b['state_root']) + hx(b['body_root'])


def beacon_root(b):
    return merkle([u64(b['slot']) + bytes(24), u64(b['proposer_index']) + bytes(24), hx(b['parent_root']),
                   hx(b['state_root']), hx(b['body_root'])])


def payload_root(e):
    chunks = lambda d: [d[i:i + 32].ljust(32, b'\0') for i in range(0, len(d), 32)]
    extra = hx(e['extra_data'])
    leaves = [hx(e['parent_hash']), hx(e['fee_recipient']).ljust(32, b'\0'), hx(e['state_root']), hx(e['receipts_root']),
              merkle(chunks(hx(e['logs_bloom']))), hx(e['prev_randao'])]
    leaves += [u64(e[k]) + bytes(24) for k in ('block_number', 'gas_limit', 'gas_used', 'timestamp')]
    leaves += [h(extra.ljust(32, b'\0') + len(extra).to_bytes(32, 'little')), int(e['base_fee_per_gas']).to_bytes(32, 'little'),
               hx(e['block_hash']), hx(e['transactions_root']), hx(e['withdrawals_root'])]
    return merkle(leaves + [u64(e[k]) + bytes(24) for k in ('blob_gas_used', 'excess_blob_gas')])


def branch(leaf, proof, gindex, root):
    """Same walk as fw/consensus.c branch(): even gindex hashes (value, sibling)."""
    for sibling in proof:
        leaf = h(leaf + sibling) if gindex % 2 == 0 else h(sibling + leaf)
        gindex //= 2
    if gindex != 1 or leaf != root:
        raise ValueError('SSZ branch does not reach its root')


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def replay_update(d, receipt_fields):
    """Merkle parts of lc_update (no BLS): finalized root, finality branch, execution branch, block/state root."""
    f, a = d['finalized_header'], d['attested_header']
    root = beacon_root(f['beacon'])
    require(root == receipt_fields['beacon root'][1], 'finalized header root differs from receipt beacon root')
    branch(root, [hx(x) for x in d['finality_branch']], 169, hx(a['beacon']['state_root']))
    branch(payload_root(f['execution']), [hx(x) for x in f['execution_branch']], 25, hx(f['beacon']['body_root']))
    require(hx(f['execution']['state_root']) == receipt_fields['execution state root'][1], 'state root differs from receipt')
    require(int(f['execution']['block_number']) == receipt_fields['execution block'][1], 'block differs from receipt')
    require(int(f['beacon']['slot']) == receipt_fields['finalized slot'][1], 'slot differs from receipt')
    votes = bin(int(d['sync_aggregate']['sync_committee_bits'], 16)).count('1')
    require(votes >= 342, 'fewer than 342 of 512 participants')
    return votes


def crypto(root):
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    import cbor2
    from verify_receipt import verify

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, KeyError, IndexError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    def es256(pub, raw):
        protected, _, payload, sig = cbor2.loads(raw).value
        pub.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')),
                   cbor2.dumps(['Signature1', protected, b'', payload]), ec.ECDSA(hashes.SHA256()))
        return cbor2.loads(payload)

    record, chain = load(root, 'record'), [root / p for p in CHAIN]
    receipt, token = record_bytes(root)
    fields = decode.receipt_fields(receipt)
    image = decode.image_facts(read(root, 'image'))
    checkpoint, genesis = network_h(root)

    # 1. The unchanged verifier with the ARoT reference taken from the image, not from the archived result.
    result = verify(record, chain, image['digest'], True)
    require(result == load(root, 'verified'), 'verify_receipt.py result differs from archived receipt-verified.json')
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / 'negative.json'
        subprocess.run([sys.executable, '-B', str(root / FILES['test_receipt']), str(root / FILES['record']), '--chain',
                        *map(str, chain), '--expected-arot', image['digest'], '--output', str(out)],
                       check=True, capture_output=True, text=True)
        require(out.read_bytes() == read(root, 'negative'), 'test_receipt.py output differs from archived receipt-negative.json')

    # 2. Device key: same SE key as the native SiMG301 page.
    leaf = x509.load_pem_x509_certificate(chain[0].read_bytes()).public_key()
    xy = leaf.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    claims = es256(leaf, token)
    native = es256(leaf, bytes.fromhex(read(root, 'native_iat').decode().strip()))
    require(claims[-75009] == native[-75009] == b'\x01' + h(xy), 'UEID differs from the native page / SE key')
    prot = [c for c in claims[-75006] if c[1] == 'PRoT']
    native_arot = next(c[2].hex() for c in native[-75006] if c[1] == 'ARoT')
    require(prot == [c for c in native[-75006] if c[1] == 'PRoT'], 'PRoT differs from the native page token')

    # 3. Image: ARoT, owner signature, and the checkpoint compiled into the measured range.
    owner = serialization.load_pem_public_key(read(root, 'owner'))
    owner.verify(utils.encode_dss_signature(int.from_bytes(image['signature'][:32], 'big'), int.from_bytes(image['signature'][32:], 'big')),
                 bytes.fromhex(image['digest']), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    at, _ = decode.network_pair(image['measured'], checkpoint, genesis)

    # 4. Checkpoint coherence across receipt, record, image/network.h, build config, bootstrap, and firmware log.
    config, updates, boot = load(root, 'config'), load(root, 'updates'), load(root, 'bootstrap')['data']
    require(fields['checkpoint'][1] == checkpoint == hx(config['checkpoint']) == hx(record['checkpoint'])
            == beacon_root(boot['header']['beacon']) == hx(updates[0]['root']), 'checkpoint differs between run objects')
    require(genesis == hx(config['genesis_root']) and updates[0]['name'] == 'bootstrap', 'genesis/bootstrap mismatch')

    # 5. Accepted state: firmware log, packed input, Beacon API JSON, receipt, Helios.
    accepted = record['accepted']
    require(accepted == updates[-1] and accepted['code'] == 0, 'receipt.json accepted record is not the last firmware log entry')
    update_bin, update = read(root, 'update_bin'), load(root, 'update')
    require(h(update_bin).hex() == accepted['input_sha256'], 'packed update hash differs from input_sha256')
    d = update['data']
    require(update_bin[:112] == beacon_bytes(d['attested_header']['beacon'])
            and update_bin[112:224] == beacon_bytes(d['finalized_header']['beacon']), 'packed headers differ from Beacon API JSON')
    votes = replay_update(d, fields)
    require(fields['chain'][1] == 11155111 and update['version'] == 'fulu', 'not the Sepolia Fulu profile')
    helios = load(root, 'helios')[-1]['header']
    require(beacon_root(helios['beacon']) == fields['beacon root'][1]
            and hx(helios['execution']['state_root']) == fields['execution state root'][1], 'Helios header differs from receipt')

    # 6. Run manifest written at capture time.
    run_sha = load(root, 'run_sha')
    for key, name in RUN_FILES.items():
        require(h(read(root, key)).hex() == run_sha[name],
                'retained file differs from run SHA256.json: ' + name)

    batch = x509.load_pem_x509_certificate(chain[1].read_bytes()).public_key()
    bad_boot = json.loads(json.dumps(boot))
    bad_boot['header']['beacon']['proposer_index'] = str(int(bad_boot['header']['beacon']['proposer_index']) + 1)
    bad_state = json.loads(json.dumps(d))
    bad_state['finalized_header']['execution']['state_root'] = '0x' + flip(hx(d['finalized_header']['execution']['state_root']), 0).hex()
    bad_final = json.loads(json.dumps(d))
    bad_final['finality_branch'][0] = '0x' + flip(hx(d['finality_branch'][0]), 0).hex()
    bad_record = json.loads(json.dumps(record))
    bad_record['receipt_hex'] = flip(receipt, 30).hex()
    bad_record['checkpoint'] = bad_record['receipt_hex'][48:112]
    negative = {
        'token_checked_with_batch_key': rejects(lambda: es256(batch, token)),
        'token_signature_byte_flipped': rejects(lambda: es256(leaf, flip(token, len(token) - 1))),
        'native_page_image_arot_as_reference': rejects(lambda: verify(record, chain, native_arot, True)),
        'image_byte_flipped_vs_arot': rejects(lambda: require(h(flip(image['measured'], 0x200)).hex() == result['arot'], 'ARoT differs from altered image hash')),
        'image_signature_checked_with_se_key': rejects(lambda: leaf.verify(
            utils.encode_dss_signature(int.from_bytes(image['signature'][:32], 'big'), int.from_bytes(image['signature'][32:], 'big')),
            bytes.fromhex(image['digest']), ec.ECDSA(utils.Prehashed(hashes.SHA256())))),
        'receipt_checkpoint_byte_and_record_altered_together': rejects(lambda: verify(bad_record, chain, image['digest'], True)),
        'altered_checkpoint_absent_from_image': rejects(lambda: decode.network_pair(image['measured'], flip(checkpoint, 6), genesis)),
        'bootstrap_header_altered_vs_checkpoint': rejects(lambda: require(beacon_root(bad_boot['header']['beacon']) == checkpoint, 'bootstrap root differs from checkpoint')),
        'finality_branch_node_flipped': rejects(lambda: replay_update(bad_final, fields)),
        'execution_state_root_flipped_in_update': rejects(lambda: replay_update(bad_state, fields)),
        'packed_update_byte_flipped_vs_input_sha256': rejects(lambda: require(h(flip(update_bin, 500)).hex() == accepted['input_sha256'], 'input hash differs')),
        'receipt_state_root_vs_update_after_flip': rejects(lambda: replay_update(d, decode.receipt_fields(flip(receipt, 110)))),
    }
    return {
        'verify_receipt_py': 'pass: unchanged light-client/host/verify_receipt.py with --expected-arot from the image and --allow-debug; output equals receipt-verified.json',
        'test_receipt_py': 'pass: unchanged light-client/tests/test_receipt.py reran its 8 mutations; output byte-identical to receipt-negative.json',
        'device_key_binding': f'pass: token and the native page token (2026-06-12) both verify under se.pem; UEID = 0x01||SHA-256(X||Y) in both; PRoT {prot[0][2].hex()} identical',
        'arot_vs_image': f"pass: ARoT {result['arot']} = SHA-256 of image [0x{image['base']:08x}, 0x{image['sig_loc']:08x})",
        'owner_image_signature': 'pass: appended signature verifies under the owner public key from the native page',
        'checkpoint_in_image': f"pass: checkpoint||genesis at flash 0x{image['base'] + at:08x} inside the measured range",
        'checkpoint_coherence': 'pass: receipt[24:56] = network.h = consensus-config.json = receipt.json checkpoint = SSZ root of the bootstrap header = firmware bootstrap log root',
        'accepted_state_coherence': "pass: receipt.json accepted = last firmware log entry (code 0); packed input SHA-256 = input_sha256; headers match the Beacon API JSON",
        'ssz_replay_without_bls': f'pass: finalized root = receipt root; finality branch (gindex 169); execution branch (gindex 25); state root, block, slot equal the receipt; {votes}/512 participation bits',
        'helios_cross_check': 'pass: archived Helios 0.11.0 finalized header hashes to the receipt root with the same execution state root (Helios not re-run)',
        'run_manifest': f'pass: {len(RUN_FILES)} retained run files equal light-client/evidence/local-sprint/SHA256.json',
        'policy_debug_lifecycle': rejects(lambda: verify(record, chain, image['digest'], False)),
        'negative_controls': negative,
        'not_checked': ['BLS aggregate signatures and the committee chain from checkpoint to this update (MCU result is an unsigned serial log line; Helios output archived)',
                        'checkpoint authenticity against Sepolia consensus (operator-selected HTTPS source)',
                        'freshness: the challenge was chosen by the same host that relayed the data; archived receipt',
                        'certificate calendar validity and revocation', 'image rebuild from light-client source',
                        'account/storage proof, registry decision, recipient key, or encryption (no such code or evidence exists)',
                        'L1 Sepolia TEEBridge deployment or onboard() execution (prepared, not broadcast; zero L1 balance)'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    _, result = validate(HERE)
    if args.crypto:
        result['crypto'] = crypto(HERE)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
