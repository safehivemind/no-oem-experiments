"""Repository decoders for the Pixel 6a browser (not Google or AOSP tools).

keydesc_tree: DER KeyDescription (extnValue of OID 1.3.6.1.4.1.11129.2.1.17) -> node tree in
  ASN.1 value notation, named by the version-300 schema on source.android.com. Context tags,
  ENUMERATED numbers and printable OCTET STRING text appear as comments.
chain_tree: openssl blocks for the chain (tree.openssl_tree), with the leaf's attestation extension
  replaced by keydesc_tree (openssl prints it as a hex dump; the dump stays in the decoder output file).
pkmd_tree: AVB public key blob (AvbRSAPublicKeyHeader + modulus + rr) -> fields.
json_tree, diag_text: the shared helpers from tree.py, re-exported for the pixel_loader adapter.
A node is {p: path, k: key, v: scalar | c: children, o/e: open/close, m: comment, n: bytes}.
"""
import hashlib
import re
import struct

from tree import diag_text, json_tree, openssl_tree  # noqa: F401  (json_tree, diag_text re-exported)

EXT_OID = '1.3.6.1.4.1.11129.2.1.17'
TOP = ('attestationVersion', 'attestationSecurityLevel', 'keyMintVersion', 'keymintSecurityLevel',
       'attestationChallenge', 'uniqueId', 'softwareEnforced', 'hardwareEnforced')
SECURITY_LEVEL = ('Software', 'TrustedEnvironment', 'StrongBox')
BOOT_STATE = ('Verified', 'SelfSigned', 'Unverified', 'Failed')
# AuthorizationList, version 300 schema: tag -> (name, type)
AUTH = {1: ('purpose', 'SET'), 2: ('algorithm', 'INT'), 3: ('keySize', 'INT'), 4: ('blockMode', 'SET'),
        5: ('digest', 'SET'), 6: ('padding', 'SET'), 10: ('ecCurve', 'INT'), 200: ('rsaPublicExponent', 'INT'),
        203: ('mgfDigest', 'SET'), 303: ('rollbackResistance', 'NULL'), 305: ('earlyBootOnly', 'NULL'),
        400: ('activeDateTime', 'INT'), 401: ('originationExpireDateTime', 'INT'),
        402: ('usageExpireDateTime', 'INT'), 405: ('usageCountLimit', 'INT'), 503: ('noAuthRequired', 'NULL'),
        504: ('userAuthType', 'INT'), 505: ('authTimeout', 'INT'), 506: ('allowWhileOnBody', 'NULL'),
        507: ('trustedUserPresenceReq', 'NULL'), 508: ('trustedConfirmationReq', 'NULL'),
        509: ('unlockedDeviceReq', 'NULL'), 701: ('creationDateTime', 'INT'), 702: ('origin', 'INT'),
        704: ('rootOfTrust', 'ROT'), 705: ('osVersion', 'INT'), 706: ('osPatchLevel', 'INT'),
        709: ('attestationApplicationId', 'AAID'), 710: ('attestationIdBrand', 'OCTETS'),
        711: ('attestationIdDevice', 'OCTETS'), 712: ('attestationIdProduct', 'OCTETS'),
        713: ('attestationIdSerial', 'OCTETS'), 714: ('attestationIdImei', 'OCTETS'),
        715: ('attestationIdMeid', 'OCTETS'), 716: ('attestationIdManufacturer', 'OCTETS'),
        717: ('attestationIdModel', 'OCTETS'), 718: ('vendorPatchLevel', 'INT'), 719: ('bootPatchLevel', 'INT'),
        720: ('deviceUniqueAttestation', 'NULL'), 723: ('attestationIdSecondImei', 'OCTETS')}


def tlvs(data):
    """Top-level DER TLVs as (class, constructed, tag number, value); indefinite length is an error."""
    out, i = [], 0
    while i < len(data):
        b = data[i]
        cls, cons, tag = b >> 6, bool(b & 0x20), b & 0x1f
        i += 1
        if tag == 0x1f:
            tag = 0
            while True:
                tag = tag << 7 | data[i] & 0x7f
                i += 1
                if not data[i - 1] & 0x80:
                    break
        n = data[i]
        i += 1
        if n == 0x80:
            raise ValueError('Indefinite length is not DER')
        if n > 0x80:
            n, i = int.from_bytes(data[i:i + (n & 0x7f)], 'big'), i + (n & 0x7f)
        if i + n > len(data):
            raise ValueError('TLV overruns its container')
        out.append((cls, cons, tag, data[i:i + n]))
        i += n
    return out


def one(data, cls, tag):
    items = tlvs(data)
    if len(items) != 1 or items[0][0] != cls or items[0][2] != tag:
        raise ValueError(f'Expected one TLV class {cls} tag {tag}')
    return items[0][3]


def leaf(p, k, v, m=None, n=None):
    node = {'p': p, 'v': v} if k is None else {'p': p, 'k': k, 'v': v}
    if m:
        node['m'] = m
    if n is not None:
        node['n'] = n
    return node


def octets(p, k, b, m=None):
    text = b.decode('ascii') if b and all(32 <= c < 127 for c in b) else None
    note = '; '.join(x for x in (m, text and f'ASCII "{text}"') if x) or None
    return leaf(p, k, f"'{b.hex().upper()}'H", note, len(b))


def integer(b):
    return int.from_bytes(b, 'big', signed=True)


def enum(p, k, b, names):
    if len(b) != 1 or b[0] >= len(names):
        raise ValueError(f'Unexpected ENUMERATED value at {p}')
    return leaf(p, k, names[b[0]], f'ENUMERATED {b[0]}')


def sequence(p, k, children, m=None, o='{'):
    node = {'p': p, 'o': o, 'e': '}', 'c': children}
    if k is not None:
        node['k'] = k
    if m:
        node['m'] = m
    return node


def root_of_trust(p, der):
    key, locked, state, digest = tlvs(one(der, 0, 16))
    if [t[2] for t in (key, locked, state, digest)] != [4, 1, 10, 4]:
        raise ValueError('RootOfTrust is not OCTET STRING, BOOLEAN, ENUMERATED, OCTET STRING')
    if locked[3] not in (b'\x00', b'\xff'):
        raise ValueError('Non-DER BOOLEAN')
    return [octets(p + '/verifiedBootKey', 'verifiedBootKey', key[3]),
            leaf(p + '/deviceLocked', 'deviceLocked', 'TRUE' if locked[3] == b'\xff' else 'FALSE'),
            enum(p + '/verifiedBootState', 'verifiedBootState', state[3], BOOT_STATE),
            octets(p + '/verifiedBootHash', 'verifiedBootHash', digest[3])]


def application_id(p, der):
    infos, digests = tlvs(one(der, 0, 16))
    if infos[2] != 17 or digests[2] != 17:
        raise ValueError('AttestationApplicationId sets missing')
    pkgs = []
    for i, (_, _, tag, body) in enumerate(tlvs(infos[3])):
        name, version = tlvs(body)
        q = f'{p}/package_infos/{i}'
        pkgs.append(sequence(q, None, [octets(q + '/package_name', 'package_name', name[3]),
                                       leaf(q + '/version', 'version', str(integer(version[3])))]))
    digs = [octets(f'{p}/signature_digests/{i}', None, body) for i, (_, _, _, body) in enumerate(tlvs(digests[3]))]
    return [sequence(p + '/package_infos', 'package_infos', pkgs, 'SET OF AttestationPackageInfo'),
            sequence(p + '/signature_digests', 'signature_digests', digs, 'SET OF OCTET STRING')]


def auth_list(p, der):
    out, last = [], -1
    for cls, _, tag, body in tlvs(der):
        if cls != 2 or tag not in AUTH:
            raise ValueError(f'Unknown AuthorizationList entry [{tag}] at {p}')
        if tag <= last:
            raise ValueError(f'AuthorizationList tags not ascending at [{tag}]')
        last = tag
        name, kind = AUTH[tag]
        q, note = f'{p}/{name}', f'[{tag}] EXPLICIT'
        (_, _, inner, val), = tlvs(body)
        if kind == 'SET':
            out.append(sequence(q, name, [leaf(f'{q}/{i}', None, str(integer(v))) for i, (_, _, _, v) in enumerate(tlvs(val))],
                                note + ' SET OF INTEGER'))
        elif kind == 'INT':
            out.append(leaf(q, name, str(integer(val)), note + ' INTEGER'))
        elif kind == 'NULL':
            if inner != 5 or val:
                raise ValueError('Expected NULL at ' + q)
            out.append(leaf(q, name, 'NULL', note + ' NULL'))
        elif kind == 'OCTETS':
            out.append(octets(q, name, val, note + ' OCTET STRING'))
        elif kind == 'ROT':
            out.append(sequence(q, name, root_of_trust(q, body), note + ' RootOfTrust'))
        elif kind == 'AAID':
            out.append(sequence(q, name, application_id(q, val),
                                f'{note} OCTET STRING, {len(val)} bytes, CONTAINING AttestationApplicationId',
                                'CONTAINING {'))
    return out


def pem_ders(text):
    """DER certificates from a PEM file, in file order."""
    import base64
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----\n(.*?)-----END CERTIFICATE-----', text, re.S)
    return [base64.b64decode(''.join(b.split())) for b in blocks]


def leaf_extension(der):
    """extnValue of the attestation extension in a DER certificate (RFC 5280 walk)."""
    tbs = tlvs(one(der, 0, 16))[0][3]
    exts = [v for c, _, t, v in tlvs(tbs) if c == 2 and t == 3]
    oid = bytes.fromhex('060a2b06010401d679020111')
    found = [e for e in tlvs(one(exts[0], 0, 16)) if e[3].startswith(oid)]
    if len(found) != 1:
        raise ValueError('Expected one attestation extension')
    return tlvs(found[0][3])[-1][3]  # Extension ::= SEQUENCE { extnID, critical?, extnValue OCTET STRING }


def keydesc_tree(ext, path):
    """KeyDescription children for the extension node at `path`."""
    fields = tlvs(one(ext, 0, 16))
    if [f[2] for f in fields] != [2, 10, 2, 10, 4, 4, 16, 16]:
        raise ValueError('KeyDescription field types differ from the schema')
    kids = []
    for name, (_, _, tag, val) in zip(TOP, fields):
        q = f'{path}/{name}'
        if tag == 2:
            kids.append(leaf(q, name, str(integer(val))))
        elif tag == 10:
            kids.append(enum(q, name, val, SECURITY_LEVEL))
        elif tag == 4:
            kids.append(octets(q, name, val))
        else:
            kids.append(sequence(q, name, auth_list(q, val), 'AuthorizationList'))
    return kids


def ext_node_path(i):
    return f'/{i}/Certificate/Data/X509v3 extensions/{EXT_OID}'


def chain_tree(texts, names, ext):
    """One child per certificate (leaf first); the leaf's attestation extension is decoded."""
    kids = []
    for i, (text, name) in enumerate(zip(texts, names)):
        nodes = openssl_tree(text, f'/{i}')
        if i == 0:
            node = find(nodes, ext_node_path(0))
            node.update(o='SEQUENCE {', e='}', m='extnValue: DER KeyDescription, decoded by repository decoder decode.py',
                        c=keydesc_tree(ext, node['p']))
            node.pop('v')
            node.pop('n')
        kids.append({'p': f'/{i}', 'k': f'[{i}] {name}', 'o': '', 'c': nodes})
    return {'p': '', 'o': '', 'm': 'leaf → root; order as captured in chain.pem, checked by issuer signatures', 'c': kids}


def find(nodes, path):
    for n in nodes:
        if n['p'] == path:
            return n
        if path.startswith(n['p'] + '/') and 'c' in n:
            return find(n['c'], path)
    raise KeyError(path)


def pkmd_tree(blob, name):
    """AVB public key blob as written by avbtool extract_public_key (big-endian header)."""
    bits, n0inv = struct.unpack('!II', blob[:8])
    if len(blob) != 8 + 2 * bits // 8:
        raise ValueError('Public key blob length does not match key_num_bits')
    mod, rr = blob[8:8 + bits // 8], blob[8 + bits // 8:]
    return {'p': '', 'o': '{', 'e': '}', 'm': f'repository view of {name} (AvbRSAPublicKeyHeader, modulus, rr)', 'c': [
        leaf('/sha256', 'SHA-256(file)', hashlib.sha256(blob).hexdigest()),
        leaf('/sha1', 'SHA-1(file)', hashlib.sha1(blob).hexdigest()),
        leaf('/key_num_bits', 'key_num_bits', str(bits)),
        leaf('/n0inv', 'n0inv', f'0x{n0inv:08x}'),
        leaf('/modulus', 'modulus', mod.hex(), n=len(mod)),
        leaf('/rr', 'rr', rr.hex(), n=len(rr))]}


ALLOWLIST_ROWS = (
    ('contract', 'AndroidKeyAttestationVerifier (Base Sepolia, chain 84532)', r'`AndroidKeyAttestationVerifier`\n`(0x[0-9a-fA-F]{40})`', 'readme'),
    ('authorizing_tx', 'addAllowedBootHash transaction for v4', r'- v4 `485bd440…` — tx `(0x[0-9a-f]{64})`', 'readme'),
    ('block', 'block', r'- v4 `485bd440…` — tx `0x[0-9a-f]{64}`, block (\d+)', 'readme'),
    ('queried_digest', 'allowedBootHashes(bytes32) argument', r'H=(0x[0-9a-f]{64})', 'log'),
    ('read_back', 'allowedBootHashes(bytes32)(bool) result, 2026-09-03T19:31:19Z', r'\n\n(true|false)\n', 'log'))


def allowlist_tree(readme, log):
    """Values quoted from the OTA evidence README and the 2026-09-03 session-log excerpt."""
    texts = {'readme': readme, 'log': log}
    kids = []
    for p, k, rx, src in ALLOWLIST_ROWS:
        found = re.findall(rx, texts[src])
        if len(found) != 1:
            raise ValueError(f'Expected exactly one {p} in {src}: {found}')
        kids.append(leaf('/' + p, k, found[0]))
    return {'p': '', 'o': '{', 'e': '}', 'm': 'repository record assembled from packaged text records; no chain read here', 'c': kids}
