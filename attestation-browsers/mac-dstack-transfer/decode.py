"""Repository decoders for the Mac-dstack transfer companion (not Apple, Intel, Phala or Ethereum tools).

json_tree / files_tree: JSON documents as node trees (common tree.json_tree), keys and order as retained.
  Hex strings of 32+ bytes and text over 120 characters carry a byte count so they fold.
response_tree: a host-saved operation response; the base64 App Attest assertion and the ABI-encoded
  dstack proof are decoded into sibling nodes marked as derived views.
attestation_tree: Mac attestation.cbor through the native macOS adapter's cbor_tree, plus its
  authData split by the native authdata_nodes.
receipts_tree: retained transaction receipts with event logs decoded by the event table below
  (signatures copied from the contract sources in source/).
immutables_tree: constructor immutables read from retained runtime bytecode at the compiler's
  immutableReferences offsets.
quote_fields: selected TDX TD-report fields at fixed quote-v4 offsets (no signature check).
Node format: {p, k, v | c, o, e, m, n}; see common/ADAPTER-GUIDE.md.
"""
import base64
import json

from eth_abi import decode as abi_decode
from eth_utils import keccak

import macos_decode as native  # unchanged copy of the macOS App Attest page decoder
from tree import diag_text, json_tree as tree_json, seg

EVENTS = {  # name(types) -> field names; indexed fields come first as declared in the sources
    'Checked(bytes32,bytes32,address,bytes32,bytes32)': (3, ('member', 'category', 'owner', 'context', 'sessionKeyHash')),
    'Claimed(bytes32,address)': (2, ('member', 'recipient')),
    'Bootstrapped(bytes32,bytes32,uint256,uint256)': (2, ('scope', 'member', 'x', 'y')),
    'KeyReceipt(bytes32,bytes32,bytes32,bytes32)': (2, ('scope', 'member', 'envelopeDigest', 'context')),
    'CategoryAdded(bytes32,bytes32,bytes32,address,bytes32,bool)': (1, ('category', 'family', 'policy', 'adapter', 'codeHash', 'overallEligible')),
    'CategoryEnabled(bytes32,bool)': (1, ('category', 'enabled')),
    'Paused(bool)': (0, ('paused',)),
    'Enrolled(bytes32,uint64)': (1, ('keyId', 'expires')),
    'Asserted(bytes32,uint32,bytes32)': (1, ('keyId', 'counter', 'context')),
    'Transfer(address,address,uint256)': (2, ('from', 'to', 'value')),
    'Transfer(address,address,uint256)#721': (3, ('from', 'to', 'tokenId')),
}
PROOF = ('code', 'messageHash', 'messageSignature', 'appSignature', 'kmsSignature', 'derivedCompressedPubkey',
         'appCompressedPubkey', 'purpose')
TD_FIELDS = (('mr_config_id', 184), ('rtmr3', 472))  # TD report body offsets; the body starts after the 48-byte header


def hexlen(s):
    h = s[2:] if s.startswith('0x') else s
    return len(h) // 2 if len(h) >= 64 and len(h) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in h) else 0


def fold(value):
    """Hex strings of 32+ bytes and text over 120 characters fold."""
    return (hexlen(value) or (len(value) > 120 and len(value.encode()))) if isinstance(value, str) else None


def json_tree(raw, key):
    return dict(tree_json(json.loads(raw), '', fold=fold), k=key)


def files_tree(files, key, comment):
    """Several retained JSON files side by side, keyed by file name."""
    return {'p': '', 'k': key, 'o': '{', 'e': '}', 'm': comment,
            'c': [tree_json(json.loads(raw), '/' + seg(name), name, fold) for name, raw in files]}


def repath(node, prefix):
    node = dict(node, p=prefix + node['p'])
    if 'c' in node:
        node['c'] = [repath(c, prefix) for c in node['c']]
    return node


def response_tree(raw, key):
    value = json.loads(raw)
    tree = json_tree(raw, key)
    kids = []
    for child in tree['c']:
        kids.append(child)
        if child['k'] == '"assertion"':
            dec = native.cbor_tree(base64.b64decode(value['assertion']), 'assertion')
            kids.append(dict(repath(dec, '/assertion~cbor'), k='assertion ⇢ CBOR',
                             m='derived: base64 decoded, native macOS adapter decoder'))
        if child['k'] == '"proof"':
            code, parts = abi_decode(['bytes32', '(bytes32,bytes,bytes,bytes,bytes,bytes,string)'], bytes.fromhex(value['proof'][2:]))
            vals = (code,) + tuple(parts)
            kids.append({'p': '/proof~abi', 'k': 'proof ⇢ ABI', 'o': '{', 'e': '}',
                         'm': 'derived: abi.decode(proof, (bytes32, DstackProof)) as in DstackAdmissionV1.verify',
                         'c': [{'p': '/proof~abi/' + n, 'k': n, **({'v': json.dumps(v)} if isinstance(v, str) else
                                {'v': f"0x{v.hex()}", 'n': len(v)})} for n, v in zip(PROOF, vals)]})
    tree['c'] = kids
    return tree


def attestation_tree(raw, key):
    tree = dict(native.cbor_tree(raw, 'attestation'), k=key)
    auth = native.loads_exact(raw)['authData']
    tree['c'].append({'p': '/authData~layout', 'k': 'authData ⇢ layout', 'o': '{', 'e': '}',
                      'm': 'derived: split by the native authdata_nodes', 'c': native.authdata_nodes(auth, '/authData~layout', True)})
    return tree


def event_table():
    table = {}
    for sig, (indexed, names) in EVENTS.items():
        base = sig.split('#')[0]
        types = base[base.index('(') + 1:-1].split(',')
        table[('0x' + keccak(text=base).hex(), indexed + 1)] = (base.split('(')[0], indexed, names, types)
    return table


def app_events(abi):
    table = {}
    for e in (x for x in abi if x['type'] == 'event'):
        types = [i['type'] for i in e['inputs']]
        ordered = [i for i in e['inputs'] if i['indexed']] + [i for i in e['inputs'] if not i['indexed']]
        table[('0x' + keccak(text=f"{e['name']}({','.join(types)})").hex(), sum(i['indexed'] for i in e['inputs']) + 1)] = (
            e['name'], sum(i['indexed'] for i in e['inputs']), tuple(i['name'] for i in ordered), [i['type'] for i in ordered])
    return table


def show(t, v):
    if isinstance(v, bytes):
        return {'v': '0x' + v.hex(), 'n': len(v)} if len(v) >= 32 else {'v': '0x' + v.hex()}
    if t == 'address':
        return {'v': v}
    if t == 'bool':
        return {'v': json.dumps(v)}
    return {'v': hex(v) if t == 'uint256' and v >= 1 << 64 else str(v)}


def log_node(log, p, table):
    name, indexed, names, types = table[(log['topics'][0], len(log['topics']))]
    values = [abi_decode([t], bytes.fromhex(x[2:]))[0] for t, x in zip(types[:indexed], log['topics'][1:])]
    values += list(abi_decode(types[indexed:], bytes.fromhex(log['data'][2:]))) if types[indexed:] else []
    return {'p': p, 'k': name, 'o': '{', 'e': '}', 'm': f"log {log['logIndex']} · {log['address']}", 'c': [
        dict({'p': f'{p}/{n}', 'k': n}, **show(t, v)) for n, t, v in zip(names, types, values)]}


def receipts_tree(receipts, abi):
    table = {**event_table(), **app_events(abi)}
    kids = []
    for label, raw in receipts:
        r = json.loads(raw)
        p = '/' + seg(label)
        kids.append({'p': p, 'k': label, 'o': '{', 'e': '}', 'c': [
            {'p': p + '/transactionHash', 'k': 'transactionHash', 'v': r['transactionHash'], 'n': 32},
            {'p': p + '/blockNumber', 'k': 'blockNumber', 'v': str(r['blockNumber'])},
            {'p': p + '/blockTimestamp', 'k': 'blockTimestamp', 'v': str(int(r['logs'][0]['blockTimestamp'], 16)),
             'm': 'from the first log; the receipt has no top-level timestamp'},
            {'p': p + '/from', 'k': 'from', 'v': r['from']}, {'p': p + '/to', 'k': 'to', 'v': r['to']},
            {'p': p + '/status', 'k': 'status', 'v': str(r['status'])},
            {'p': p + '/logs', 'k': 'logs', 'o': '[', 'e': ']', 'm': 'decoded with the event table in decode.py',
             'c': [log_node(log, f'{p}/logs/{i}', table) for i, log in enumerate(r['logs'])]}]})
    return {'p': '', 'k': 'selected receipts', 'o': '{', 'e': '}', 'm': 'retained RPC receipts, logs decoded', 'c': kids}


def immutables(runtime_hex, artifact):
    code = bytes.fromhex(runtime_hex.strip().removeprefix('0x'))
    refs = artifact['deployedBytecode']['immutableReferences']
    values = []
    for ref in sorted(refs, key=int):
        seen = {code[r['start']:r['start'] + r['length']] for r in refs[ref]}
        if len(seen) != 1:
            raise ValueError('immutable occurrences differ in runtime code')
        values.append((refs[ref][0]['start'], seen.pop()))
    return code, values


def immutables_tree(entries):
    """entries: [(label, runtime_hex, artifact, names)] -> one node per adapter."""
    kids = []
    for label, runtime_hex, artifact, names in entries:
        code, values = immutables(runtime_hex, artifact)
        p = '/' + seg(label)
        kids.append({'p': p, 'k': label, 'o': '{', 'e': '}', 'm': f'{len(code)} runtime bytes', 'c': [
            {'p': p + '/runtimeKeccak', 'k': 'keccak256(runtime)', 'v': '0x' + keccak(code).hex(), 'n': 32}] + [
            {'p': f'{p}/{n}', 'k': n, 'v': '0x' + v.hex(), 'n': 32, 'm': f'runtime offset {at}'} for n, (at, v) in zip(names, values)]})
    return {'p': '', 'k': 'adapter immutables', 'o': '{', 'e': '}', 'm': 'read from retained runtime code', 'c': kids}


def quote_fields(quote_hex):
    q = bytes.fromhex(quote_hex)
    return {n: q[48 + at:48 + at + 48] for n, at in TD_FIELDS}


def platform_tree(raw, key):
    value = json.loads(raw)
    tree = json_tree(raw, key)
    cert = next(c for c in tree['c'] if c['k'] == '"app_certificates"')['c'][0]
    fields = quote_fields(value['app_certificates'][0]['quote'])
    at = next(i for i, c in enumerate(cert['c']) if c['k'] == '"quote"') + 1
    base = cert['p'] + '/quote~td'
    cert['c'].insert(at, {'p': base, 'k': 'quote ⇢ TD report fields', 'o': '{', 'e': '}',
                          'm': 'derived: fixed quote-v4 offsets; signature not checked here',
                          'c': [{'p': f'{base}/{n}', 'k': n, 'v': '0x' + v.hex(), 'n': 48} for n, v in fields.items()]})
    return tree


def parcel_header(parcel):
    """The 194 public bytes of a 254-byte parcel; the 60-byte sealed group key is not returned."""
    if len(parcel) != 254:
        raise ValueError('parcel must be 254 bytes')
    return {'senderSessionPublic': '0x' + parcel[:65].hex(), 'recipientSessionPublic': '0x' + parcel[65:130].hex(),
            'recipientMember': '0x' + parcel[130:162].hex(), 'scope': '0x' + parcel[162:194].hex(),
            'sealedGroupKey': 'omitted (60 bytes)'}
