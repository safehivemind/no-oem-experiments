"""Repository decoders for the macOS App Attest browser (not Apple tools).

cbor_tree: attestation or assertion CBOR -> CBOR diagnostic notation (RFC 8949 §8). Map
  keys and order are as encoded. In an assertion, the authenticatorData byte string is
  shown whole and then split beneath it by the authenticator-data layout (authdata_nodes).
authdata_tree: enrollment authData -> WebAuthn authenticator-data fields, with the COSE key
  and the extensions map decoded as CBOR; comments give byte ranges and Apple's field names.
seg, diag_text, json_tree and openssl_tree come from the shared tree.py (json_tree renders the JSON
  printed by check_evidence.py --dump-codedirectory; openssl_tree the `-certopt ext_dump` chain).
A node is {p: path, k: key, v: scalar | c: children, o/e: open/close, m: comment, n: bytes}.
"""
import io
import json

import cbor2

from tree import diag_text, json_tree, openssl_tree, seg  # noqa: F401  (shared helpers, packaged beside this file)

COSE_NAMES = {1: 'kty: EC2', 3: 'alg: ES256', -1: 'crv: P-256', -2: 'x', -3: 'y'}
FLAG_BITS = ((0x01, 'UP'), (0x04, 'UV'), (0x40, 'AT'), (0x80, 'ED'))


def cbor_node(value, path, key=None, comment=None, names=None):
    node = {'p': path}
    if key is not None:
        node['k'] = str(key) if isinstance(key, int) else json.dumps(key)
    if comment:
        node['m'] = comment
    if isinstance(value, dict):
        node.update(o='{', e='}', c=[cbor_node(v, f'{path}/{seg(k)}', k, (names or {}).get(k)) for k, v in value.items()])
    elif isinstance(value, list):
        node.update(o='[', e=']', c=[cbor_node(v, f'{path}/{i}', comment=(names or {}).get(i)) for i, v in enumerate(value)])
    elif isinstance(value, bytes):
        node.update(v=f"h'{value.hex()}'", n=len(value))
    elif isinstance(value, str):
        node['v'] = json.dumps(value)
    elif isinstance(value, int) and not isinstance(value, bool):
        node['v'] = str(value)
    else:
        raise ValueError(f'Unexpected CBOR item at {path}: {type(value).__name__}')
    return node


def loads_exact(raw):
    value = cbor2.loads(raw)
    if cbor2.dumps(value) != raw:
        raise ValueError('CBOR is not in the encoding this decoder re-serializes; refusing to normalize')
    return value


def read_cbor(data, offset):
    """Decode one CBOR item at offset; return (value, end offset)."""
    stream = io.BytesIO(data[offset:])
    value = cbor2.CBORDecoder(stream).decode()
    end = offset + stream.tell()
    if cbor2.dumps(value) != data[offset:end]:
        raise ValueError('Embedded CBOR is not in canonical re-serialization')
    return value, end


def leaf(path, key, value, comment, n=None):
    node = {'p': path, 'k': key, 'v': value, 'm': comment}
    if n:
        node['n'] = n
    return node


def authdata_nodes(data, path, attestation):
    """Split authenticator data by the WebAuthn layout; no acceptance checks here."""
    if len(data) < 37:
        raise ValueError('Authenticator data shorter than 37 bytes')
    flags = data[32]
    names = ' '.join(f'{n}=1' for bit, n in FLAG_BITS if flags & bit) or 'none'
    nodes = [leaf(f'{path}/rpIdHash', 'rpIdHash', f"h'{data[:32].hex()}'", 'bytes 0–31 · Apple: RP ID', 32),
             leaf(f'{path}/flags', 'flags', f'0x{flags:02x}', f'byte 32 · {names}'),
             leaf(f'{path}/signCount', 'signCount', str(int.from_bytes(data[33:37], 'big')), 'bytes 33–36 · Apple: counter')]
    offset = 37
    if attestation:
        if not flags & 0x40 or len(data) < 55:
            raise ValueError('Attestation authData without attested credential data')
        size = int.from_bytes(data[53:55], 'big')
        cred_end = 55 + size
        cose, cose_end = read_cbor(data, cred_end)
        acd = f'{path}/attestedCredentialData'
        nodes.append({'p': acd, 'k': 'attestedCredentialData', 'o': '', 'm': f'bytes 37–{cose_end - 1}', 'c': [
            leaf(f'{acd}/aaguid', 'aaguid', f"h'{data[37:53].hex()}'", 'bytes 37–52 · ' + json.dumps(data[37:53].rstrip(b'\0').decode()), 16),
            leaf(f'{acd}/credentialIdLength', 'credentialIdLength', str(size), 'bytes 53–54'),
            leaf(f'{acd}/credentialId', 'credentialId', f"h'{data[55:cred_end].hex()}'", f'bytes 55–{cred_end - 1}', size),
            dict(cbor_node(cose, f'{acd}/credentialPublicKey', comment=f'COSE_Key, bytes {cred_end}–{cose_end - 1}', names=COSE_NAMES),
                 k='credentialPublicKey')]})
        offset = cose_end
    if flags & 0x80:
        ext, end = read_cbor(data, offset)
        if end != len(data) or not isinstance(ext, dict):
            raise ValueError('Extensions are not one CBOR map ending the authenticator data')
        nodes.append(dict(cbor_node(ext, f'{path}/extensions', comment=f'CBOR map, bytes {offset}–{end - 1}'), k='extensions'))
    elif offset != len(data):
        raise ValueError('Trailing bytes without the extension flag')
    return nodes


def authdata_tree(data):
    return {'p': '', 'k': 'authData', 'o': '', 'm': f'authenticator data, {len(data)} bytes', 'c': authdata_nodes(data, '', True)}


def cbor_tree(raw, kind):
    value = loads_exact(raw)
    names = {0: 'credCert', 1: 'caCert'}
    if kind == 'attestation':
        tree = cbor_node(value, '', comment='attestation object')
        x5c = next(c for c in next(c for c in tree['c'] if c['k'] == '"attStmt"')['c'] if c['k'] == '"x5c"')
        for i, cert in enumerate(x5c['c']):
            cert['m'] = names.get(i, 'caCert')
        return tree
    tree = cbor_node(value, '', comment='assertion object')
    auth = next(c for c in tree['c'] if c['k'] == '"authenticatorData"')
    whole = dict(auth, p='/authenticatorData/bytes', k='bytes', m='the signed byte string as encoded')
    auth.clear()
    auth.update(p='/authenticatorData', k='"authenticatorData"', o='', m=f'bstr, {whole["n"]} bytes; split below by layout',
                c=[whole] + authdata_nodes(value['authenticatorData'], '/authenticatorData', False))
    return tree
