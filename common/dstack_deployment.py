"""Replay the selected dstack adapter deployment through a trusted Sepolia RPC.

The offline portion checks supplied files against each other. The live portion
checks the canonical, finalized RPC view at the *recorded* historical block.
It does not prove source compilation, Base KMS history, or device admission.
"""

import hashlib
import json

from eth_abi import decode, encode
from eth_utils import keccak


class HistoricalStateUnavailable(Exception):
    """The chosen RPC does not serve the selected finalized historical state."""


def need(condition, message):
    if not condition:
        raise ValueError(message)


def hx(value):
    return value.lower() if isinstance(value, str) else '0x' + bytes(value).hex()


def raw(value, size, label):
    need(isinstance(value, str) and value.startswith('0x') and len(value) == 2 + size * 2,
         label + ' must be ' + str(size) + ' bytes')
    try:
        return bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(label + ' is not hex') from exc


def _json(path):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, 'duplicate JSON key: ' + key)
            out[key] = value
        return out
    return json.loads(path.read_text(), object_pairs_hook=unique)


def check_offline(root, manifest, local_file):
    selected = manifest['contracts']['dstack_adapter']
    paths = selected['evidence']
    need(isinstance(paths, list) and len(paths) == 1, 'expected one adapter deployment record')
    record = _json(local_file(root, paths[0]))
    need(record['schema'] == 1 and record['contract'] == 'DstackAdmissionV1', 'wrong adapter record')
    need(record['chain_id'] == manifest['chain_id'] == 11155111, 'adapter chain mismatch')
    for key in ('address', 'runtime_keccak', 'source_commit'):
        need(record[key].lower() == selected[key].lower(), 'adapter manifest/record mismatch: ' + key)
    need(record['adapter_receipt']['transaction_hash'].lower() == selected['transaction_hash'].lower(),
         'adapter deployment transaction differs from manifest')
    need(record['category_receipt']['transaction_hash'].lower() == selected['category_transaction_hash'].lower(),
         'category transaction differs from manifest')
    need(record['enable_receipt']['transaction_hash'].lower() == selected['enable_transaction_hash'].lower(),
         'enable transaction differs from manifest')
    planned = manifest['planned_categories']['dstack']
    for key in ('category', 'family', 'policy'):
        need(record[key].lower() == planned[key].lower(), 'adapter planned category mismatch: ' + key)
    need(record['category'].lower() == selected['category'].lower(), 'adapter category differs from manifest')
    args = record['constructor_args']
    need(isinstance(args, list) and len(args) == 4, 'adapter constructor needs four arguments')
    need(args[0].lower() == manifest['contracts']['application']['address'].lower(),
         'adapter points at wrong application')
    for i, size in enumerate((20, 20, 20, 32)):
        raw(args[i], size, 'adapter constructor argument ' + str(i))
    need(raw(record['category'], 32, 'category') ==
         keccak(encode(['uint256', 'bytes32', 'bytes32'],
                       [1, raw(record['family'], 32, 'family'), raw(record['policy'], 32, 'policy')])),
         'adapter category derivation mismatch')
    need(record['overall_eligible'] is True, 'adapter overall eligibility differs from selected policy')
    policy = _json(local_file(root, manifest['dstack_measurement']))['expected']
    for arg, key in ((1, 'kms_root'), (2, 'app_id'), (3, 'compose_hash')):
        need(args[arg].lower() == policy[key].lower(), 'adapter constructor differs from measurement: ' + key)

    artifact_path = local_file(root, record['artifact_file'])
    artifact_bytes = artifact_path.read_bytes()
    need(hashlib.sha256(artifact_bytes).hexdigest() == record['artifact_sha256'], 'adapter artifact hash mismatch')
    artifact = _json(artifact_path)
    metadata = json.loads(artifact['rawMetadata'])
    need(metadata['compiler'] == artifact['metadata']['compiler'] and
         metadata['sources'] == artifact['metadata']['sources'] and
         metadata['settings']['compilationTarget'] == artifact['metadata']['settings']['compilationTarget'] and
         sorted(json.dumps(item, sort_keys=True) for item in metadata['output']['abi']) ==
         sorted(json.dumps(item, sort_keys=True) for item in artifact['abi']),
         'adapter artifact provenance differs from raw compiler metadata')
    need(metadata['settings']['compilationTarget'] ==
         {'contracts/dstack/DstackAdmissionV1.sol': 'DstackAdmissionV1'},
         'adapter compilation target mismatch')
    need(metadata['compiler']['version'] == '0.8.21+commit.d9974bed', 'adapter compiler pin mismatch')
    for name, info in metadata['sources'].items():
        need(hx(keccak(local_file(root, name).read_bytes())) == info['keccak256'].lower(),
             'adapter source hash mismatch: ' + name)
    need(not artifact['bytecode']['linkReferences'] and not artifact['deployedBytecode']['linkReferences'],
         'linked adapter libraries are not supported')
    abi = artifact['abi']
    constructor = next(x for x in abi if x.get('type') == 'constructor')
    types = [x['type'] for x in constructor['inputs']]
    need(types == ['address', 'address', 'bytes20', 'bytes32'], 'adapter artifact constructor ABI mismatch')
    constructor_values = [args[0], args[1], raw(args[2], 20, 'app ID'), raw(args[3], 32, 'compose')]
    creation = raw(artifact['bytecode']['object'], (len(artifact['bytecode']['object']) - 2) // 2,
                   'adapter artifact creation') + encode(types, constructor_values)
    need(hashlib.sha256(creation).hexdigest() == record['creation_sha256'],
         'adapter creation and constructor hash mismatch')

    # Solidity's immutable references locate the four constructor words in the
    # compiled runtime. The order is identified by their first read in the four
    # public immutable getter functions in this pinned ABI/build.
    template = bytearray(raw(artifact['deployedBytecode']['object'],
                             (len(artifact['deployedBytecode']['object']) - 2) // 2,
                             'adapter artifact runtime'))
    refs = list(artifact['deployedBytecode']['immutableReferences'].values())
    need(len(refs) == 4, 'unexpected adapter immutable count')
    refs.sort(key=lambda group: min(location['start'] for location in group))
    words = [encode(['address'], [args[0]]), encode(['bytes20'], [raw(args[2], 20, 'app ID')]),
             encode(['address'], [args[1]]), raw(args[3], 32, 'compose')]
    occupied = set()
    for locations, word in zip(refs, words):
        need(locations, 'empty adapter immutable reference')
        for location in locations:
            start, length = location['start'], location['length']
            need(type(start) is int and type(length) is int and length == 32 and
                 0 <= start <= len(template) - length, 'invalid adapter immutable reference')
            need(not any(pos in occupied for pos in range(start, start + length)),
                 'overlapping adapter immutable references')
            occupied.update(range(start, start + length))
            need(template[start:start + length] == bytes(32), 'adapter immutable template not empty')
            template[start:start + length] = word
    runtime = bytes(template)
    need(hx(keccak(runtime)) == record['runtime_keccak'].lower(),
         'adapter artifact runtime/immutable hash mismatch')
    checkpoint = record['finalized_observation']
    need(record['status'] == 'adapter_and_category_enabled_finalized_application_paused' and
         record['admission_status'] == 'no_fresh_member',
         'adapter record claims an unsupported deployment or admission state')
    need(checkpoint['category_enabled'] is True and
         checkpoint['application_paused'] is True and
         checkpoint['category_adapter_code_hash_matches'] is True,
         'adapter checkpoint claims a different category or application state')
    need(type(checkpoint['block_number']) is int and
         checkpoint['block_number'] >= record['enable_receipt']['block_number'],
         'adapter checkpoint precedes enable transaction')
    raw(checkpoint['block_hash'], 32, 'adapter checkpoint block hash')
    for name in ('adapter_receipt', 'category_receipt', 'enable_receipt'):
        receipt = record[name]
        need(receipt['status'] == 1 and type(receipt['block_number']) is int and
             receipt['block_number'] <= checkpoint['block_number'], name + ' is not successful before checkpoint')
        raw(receipt['transaction_hash'], 32, name + ' transaction hash')
        raw(receipt['block_hash'], 32, name + ' block hash')
    need(record['adapter_receipt']['block_number'] < record['category_receipt']['block_number'] <
         record['enable_receipt']['block_number'], 'adapter transaction order mismatch')
    return record, creation, runtime


def _rpc_bytes(w3, method, params):
    reply = w3.provider.make_request(method, params)
    if not isinstance(reply, dict) or 'error' in reply:
        message = str(reply.get('error', {})) if isinstance(reply, dict) else 'invalid reply'
        if 'historical state' in message.lower() and 'not available' in message.lower():
            raise HistoricalStateUnavailable('selected HTTPS RPC lacks historical state at the recorded checkpoint')
        raise ValueError('TLS RPC ' + method + ' rejected block-hash state read: ' + message)
    value = reply.get('result')
    need(isinstance(value, str) and value.startswith('0x') and len(value) % 2 == 0,
         'TLS RPC ' + method + ' returned malformed hex')
    try:
        return bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError('TLS RPC ' + method + ' returned malformed hex') from exc


def _event_log(receipt, address, signature, topic1, data):
    topic0 = keccak(text=signature)
    return any(hx(log['address']) == address.lower() and
               [bytes(x) for x in log['topics']] == [topic0, topic1] and
               bytes(log['data']) == data and not log.get('removed', False)
               for log in receipt['logs'])


def check_live(w3, manifest, record, creation, runtime):
    checkpoint = record['finalized_observation']
    height = checkpoint['block_number']
    selected = w3.eth.get_block(height)
    finalized = w3.eth.get_block('finalized')
    need(selected['number'] == height and hx(selected['hash']) == checkpoint['block_hash'].lower(),
         'adapter checkpoint is not canonical at recorded height')
    need(finalized['number'] >= height and
         hx(w3.eth.get_block(finalized['number'])['hash']) == hx(finalized['hash']),
         'adapter checkpoint not under stable finalized RPC head')
    app = manifest['contracts']['application']['address']
    owner = record['deployer']
    tx_specs = (
        ('adapter_receipt', None, creation),
        ('category_receipt', app, keccak(text='addCategory(bytes32,bytes32,address,bool)')[:4] +
         encode(['bytes32', 'bytes32', 'address', 'bool'],
                [raw(record['family'], 32, 'family'), raw(record['policy'], 32, 'policy'),
                 record['address'], record['overall_eligible']])),
        ('enable_receipt', app, keccak(text='setCategoryEnabled(bytes32,bool)')[:4] +
         encode(['bytes32', 'bool'], [raw(record['category'], 32, 'category'), True])),
    )
    receipts = {}
    for name, target, calldata in tx_specs:
        saved = record[name]
        tx = w3.eth.get_transaction(saved['transaction_hash'])
        receipt = w3.eth.get_transaction_receipt(saved['transaction_hash'])
        need(hx(tx['hash']) == saved['transaction_hash'].lower() and
             hx(receipt['transactionHash']) == saved['transaction_hash'].lower(), name + ' transaction mismatch')
        need(tx['chainId'] == 11155111 and hx(tx['from']) == owner.lower() and
             (hx(tx['to']) if tx['to'] else None) == (target.lower() if target else None) and
             tx['value'] == 0 and bytes(tx['input']) == calldata, name + ' calldata/context mismatch')
        need(receipt['status'] == saved['status'] == 1 and
             receipt['blockNumber'] == saved['block_number'] and
             hx(receipt['blockHash']) == saved['block_hash'].lower(), name + ' receipt mismatch')
        need(hx(w3.eth.get_block(saved['block_number'])['hash']) == saved['block_hash'].lower(),
             name + ' is not canonical under selected RPC')
        need(saved['block_number'] <= height, name + ' is after checkpoint')
        receipts[name] = receipt
    need(hx(receipts['adapter_receipt']['contractAddress']) == record['address'].lower(),
         'adapter deployment address mismatch')
    need(_event_log(receipts['category_receipt'], app,
                    'CategoryAdded(bytes32,bytes32,bytes32,address,bytes32,bool)',
                    raw(record['category'], 32, 'category'),
                    encode(['bytes32', 'bytes32', 'address', 'bytes32', 'bool'],
                           [raw(record['family'], 32, 'family'), raw(record['policy'], 32, 'policy'),
                            record['address'], raw(record['runtime_keccak'], 32, 'adapter runtime'), True])),
         'category registration event mismatch')
    need(_event_log(receipts['enable_receipt'], app, 'CategoryEnabled(bytes32,bool)',
                    raw(record['category'], 32, 'category'), encode(['bool'], [True])),
         'category enable event mismatch')

    ref = {'blockHash': checkpoint['block_hash'], 'requireCanonical': True}
    adapter_code = _rpc_bytes(w3, 'eth_getCode', [record['address'], ref])
    need(adapter_code == runtime, 'adapter runtime differs at selected checkpoint')
    app_code = _rpc_bytes(w3, 'eth_getCode', [app, ref])
    need(hx(keccak(app_code)) == manifest['contracts']['application']['runtime_keccak'].lower(),
         'application runtime differs at adapter checkpoint')
    for getter, expected, typ in (
        ('application()', record['constructor_args'][0], 'address'),
        ('kmsRoot()', record['constructor_args'][1], 'address'),
        ('appId()', raw(record['constructor_args'][2], 20, 'app ID'), 'bytes20'),
        ('approvedComposeHash()', raw(record['constructor_args'][3], 32, 'compose'), 'bytes32'),
    ):
        response = _rpc_bytes(w3, 'eth_call',
                              [{'to': record['address'], 'data': hx(keccak(text=getter)[:4])}, ref])
        value = decode([typ], response)[0]
        need(value.lower() == expected.lower() if isinstance(value, str) else value == expected,
             'adapter immutable getter mismatch: ' + getter)
    category_data = keccak(text='categories(bytes32)')[:4] + raw(record['category'], 32, 'category')
    response = _rpc_bytes(w3, 'eth_call', [{'to': app, 'data': hx(category_data)}, ref])
    category = decode(['address', 'bytes32', 'bytes32', 'bytes32', 'bool', 'bool'], response)
    expected_category = (record['address'], raw(record['runtime_keccak'], 32, 'runtime'),
                         raw(record['family'], 32, 'family'), raw(record['policy'], 32, 'policy'), True, True)
    need(category[0].lower() == expected_category[0].lower() and category[1:] == expected_category[1:],
         'category state differs at recorded finalized checkpoint')
    paused = decode(['bool'], _rpc_bytes(w3, 'eth_call',
                                         [{'to': app, 'data': hx(keccak(text='paused()')[:4])}, ref]))[0]
    need(paused is True, 'application pause state differs at recorded checkpoint')
    need(hx(w3.eth.get_block(height)['hash']) == checkpoint['block_hash'].lower(),
         'adapter checkpoint changed during replay')
