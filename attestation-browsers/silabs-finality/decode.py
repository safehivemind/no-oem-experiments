"""Repository decoders for the SiMG301 finality-receipt browser (not Silicon Labs or Ethereum tools).

receipt_tree: the 168-byte chip-final-v1 transcript, split by the layout in
  light-client/fw/app_process.c (command 47), plus its SHA-256 (the IAT nonce).
json_tree: tree.json_tree with the file name as the root key.
image_tree: the native SiMG301 signed-image view, plus where the build-pinned
  checkpoint||genesis pair (network.h) sits inside the measured range.
device_tree: the SE leaf key, its UEID, and the UEID of the native page's token.
COSE and signed-image decoding come from the native page's decoder, ../silabs-simg301/decode.py,
which check.py loads as simg301_decode; tree helpers come from ../common/tree.py.
"""
import hashlib
import json

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import serialization

import simg301_decode as native
from tree import diag_text, json_tree as tree_json, seg  # noqa: F401  (diag_text is used via decode.diag_text)

RECEIPT = (('domain', 16, 'bytes'), ('chain', 8, 'u64'), ('checkpoint', 32, 'bytes'), ('finalized slot', 8, 'u64'),
           ('beacon root', 32, 'bytes'), ('execution block', 8, 'u64'), ('execution state root', 32, 'bytes'),
           ('verifier challenge', 32, 'bytes'))
image_facts = native.image_facts


def token_tree(raw):
    tree = native.cose_tree(raw)
    tree['k'] = 'token_hex'
    return tree


def path(key):
    return '/' + key.replace(' ', '_')


def receipt_fields(raw):
    if len(raw) != 168:
        raise ValueError('chip-final-v1 receipt must be 168 bytes')
    out, at = {}, 0
    for key, n, kind in RECEIPT:
        chunk = raw[at:at + n]
        out[key] = (at, int.from_bytes(chunk, 'big') if kind == 'u64' else chunk)
        at += n
    return out


def receipt_tree(raw):
    kids = []
    for (key, n, kind), (at, value) in zip(RECEIPT, receipt_fields(raw).values()):
        node = {'p': path(key), 'k': key, 'm': f'[{at}:{at + n}]' + (' u64 BE' if kind == 'u64' else '')}
        if kind == 'u64':
            node['v'] = str(value)
        else:
            node.update(v=f"h'{value.hex()}'", n=n)
        kids.append(node)
    kids[0]['m'] += ' ' + json.dumps(raw[:16].rstrip(b'\0').decode())
    kids.append({'p': '/sha256', 'k': 'SHA-256(receipt)', 'v': f"h'{hashlib.sha256(raw).hexdigest()}'", 'n': 32,
                 'm': 'derived, not transmitted'})
    return {'p': '', 'k': 'receipt_hex', 'o': '{', 'e': '}', 'm': '168-byte receipt, fw/app_process.c layout', 'c': kids}


def json_tree(raw, key):
    tree = tree_json(json.loads(raw))
    tree['k'] = key
    return tree


def network_pair(measured, checkpoint, genesis):
    pair = checkpoint + genesis
    if measured.count(pair) != 1:
        raise ValueError('checkpoint||genesis pair is not present exactly once in the measured range')
    return measured.index(pair), [i for i in range(len(measured)) if measured.startswith(checkpoint, i)]


def image_tree(data, name, checkpoint, genesis):
    tree = native.image_tree(data, name)
    f = image_facts(data)
    at, hits = network_pair(f['measured'], checkpoint, genesis)
    tree['k'] = name
    tree['c'].insert(-1, {'p': '/network', 'k': 'network.h lc_config {checkpoint, genesis}', 'o': '{', 'e': '}',
                          'm': 'located by this decoder by byte search', 'c': [
        {'p': '/network/at', 'k': 'flash address', 'v': f"0x{f['base'] + at:08x}"},
        {'p': '/network/checkpoint', 'k': 'checkpoint', 'v': f"h'{checkpoint.hex()}'", 'n': 32},
        {'p': '/network/genesis', 'k': 'genesis', 'v': f"h'{genesis.hex()}'", 'n': 32},
        {'p': '/network/checkpoint_hits', 'k': 'checkpoint occurrences in measured range',
         'v': ', '.join(f"0x{f['base'] + i:08x}" for i in hits)}]})
    return tree


def device_tree(se_pem, chain_pems, native_token):
    leaf = x509.load_pem_x509_certificate(se_pem)
    xy = leaf.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    cn = leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    claims = cbor2.loads(cbor2.loads(native_token).value[2])
    ueid = b'\x01' + hashlib.sha256(xy).digest()
    root_der = x509.load_pem_x509_certificate(chain_pems[-1][1]).public_bytes(serialization.Encoding.DER)
    return {'p': '', 'k': 'SE device key', 'o': '{', 'e': '}', 'm': 'repository view: se.pem and the native page token', 'c': [
        {'p': '/subject', 'k': 'se.pem subject CN', 'v': json.dumps(cn)},
        {'p': '/xy', 'k': 'public key X||Y (P-256)', 'v': f"h'{xy.hex()}'", 'n': 64},
        {'p': '/ueid', 'k': '0x01 || SHA-256(X||Y)', 'v': f"h'{ueid.hex()}'", 'n': 33},
        {'p': '/native_ueid', 'k': 'native token -75009 (2026-06-12)', 'v': f"h'{claims[-75009].hex()}'", 'n': 33},
        {'p': '/files', 'k': 'certificate files (SHA-256)', 'o': '{', 'e': '}', 'c': [
            {'p': '/files/' + seg(n), 'k': n, 'v': hashlib.sha256(b).hexdigest()} for n, b in chain_pems]},
        {'p': '/root_pin', 'k': 'Device Root CA DER SHA-256', 'v': hashlib.sha256(root_der).hexdigest()}]}
