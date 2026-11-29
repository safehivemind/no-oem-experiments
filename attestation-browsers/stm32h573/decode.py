"""Repository decoders for the STM32H573 browser (not ST tools).

token_tree: SMAK_Appli hex dump -> COSE_Sign1 in CBOR diagnostic notation (RFC 8949 §8, << >> for
  bstr-wrapped CBOR), plus any bytes the dump printed past the end of the COSE item. Claim keys keep
  their numeric labels; comments carry the names of ST's IAT_Verifier (iatverifier/const.py).
openssl_tree, diag_text, seg: shared helpers from tree.py.
image_tree: MCUboot-format NS application image -> header, TLVs, the boot record (field names from
  MCUboot bootutil/image.h), plus the measurement of its plaintext payload computed by measure().
  Here the image is held as its header and TLV areas only (expand() restores the layout with a
  zero-filled payload slot); the encrypted payload is not included.
issuer_tree: ECDSA public-key recovery over two leaves, their intersection, and a positive control.
A node is {p: path, k: key, v: scalar | c: children, o/e: open/close, m: comment, n: bytes}.
"""
import hashlib
import io
import json
import re
import struct

import cbor2

from tree import diag_text, openssl_tree, seg  # noqa: F401  (shared helpers in ../common)

# ST IAT_Verifier names (X-CUBE-SEC-M-H5 v2.1.0 Utilities/PC_Software/IAT_Verifier/iatverifier/const.py).
CLAIM_NAMES = {-75000: 'PROFILE_ID', -75001: 'CLIENT_ID', -75002: 'SECURITY_LIFECYCLE', -75003: 'IMPLEMENTATION_ID',
               -75004: 'BOOT_SEED', -75005: 'HARDWARE_ID', -75006: 'SW_COMPONENTS', -75007: 'NO_MEASUREMENTS',
               -75008: 'CHALLENGE', -75009: 'INSTANCE_ID', -75010: 'ORIGINATOR'}
COMPONENT_NAMES = {1: 'SW_COMPONENT_TYPE', 2: 'MEASUREMENT_VALUE', 4: 'SW_COMPONENT_VERSION', 5: 'SIGNER_ID',
                   6: 'MEASUREMENT_DESCRIPTION'}
COSE_POSITIONS = ('protected', 'unprotected', 'payload', 'signature')
IMAGE_MAGIC, TLV_INFO_MAGIC, TLV_PROT_INFO_MAGIC = 0x96F3B83D, 0x6907, 0x6908
TLV_NAMES = {0x01: 'IMAGE_TLV_KEYHASH', 0x02: 'IMAGE_TLV_PUBKEY', 0x10: 'IMAGE_TLV_SHA256', 0x22: 'IMAGE_TLV_ECDSA256',
             0x32: 'IMAGE_TLV_ENC_EC256', 0x50: 'IMAGE_TLV_SEC_CNT', 0x60: 'IMAGE_TLV_BOOT_RECORD'}


def comment_for(path, key):
    if path.endswith('/2') and path.count('/') <= 2:
        return CLAIM_NAMES.get(key)
    if re.search(r'/-75006/\d+$', path) or path.endswith('/0x0060'):
        return COMPONENT_NAMES.get(key)


def cbor_node(value, path, key=None, comment=None):
    node = {'p': path}
    if key is not None:
        node['k'] = str(key) if isinstance(key, int) else json.dumps(key)
    if comment:
        node['m'] = comment
    if isinstance(value, dict):
        node.update(o='{', e='}', c=[cbor_node(v, f'{path}/{seg(k)}', k, comment_for(path, k)) for k, v in value.items()])
    elif isinstance(value, list):
        node.update(o='[', e=']', c=[cbor_node(v, f'{path}/{i}') for i, v in enumerate(value)])
    elif isinstance(value, bytes):
        node.update(v=f"h'{value.hex()}'", n=len(value))
    elif isinstance(value, str):
        node['v'] = json.dumps(value)
    elif isinstance(value, int) and not isinstance(value, bool):
        node['v'] = str(value)
    else:
        raise ValueError(f'Unexpected CBOR item at {path}: {type(value).__name__}')
    return node


def split_dump(dump):
    """Hex dump -> (COSE_Sign1 bytes, trailing bytes). The first CBOR item must re-encode exactly."""
    raw = bytes.fromhex(''.join(dump.split()))
    fp = io.BytesIO(raw)
    tag = cbor2.CBORDecoder(fp).decode()
    cose = raw[:fp.tell()]
    if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18 or not isinstance(tag.value, list) or len(tag.value) != 4:
        raise ValueError('Expected tagged COSE_Sign1 (tag 18, four-element array)')
    if cbor2.dumps(tag) != cose:
        raise ValueError('COSE item is not in the encoding this decoder re-serializes; refusing to normalize')
    return cose, raw[fp.tell():]


def token_tree(dump, name):
    cose, trailing = split_dump(dump)
    protected, unprotected, payload, signature = cbor2.loads(cose).value
    items = []
    for i, (label, item) in enumerate(zip(COSE_POSITIONS, (protected, unprotected, payload, signature))):
        if i in (0, 2):
            node = cbor_node(cbor2.loads(item), f'/cose/{i}', comment=f'{label}: bstr .cbor, {len(item)} bytes')
            node['o'], node['e'] = '<<' + node['o'], node['e'] + '>>'
        else:
            node = cbor_node(item, f'/cose/{i}', comment=label)
        items.append(node)
    kids = [{'p': '/cose', 'o': '18([', 'e': '])', 'm': f'COSE_Sign1, {len(cose)} bytes', 'c': items}]
    if trailing:
        kids.append({'p': '/trailing', 'k': 'bytes printed after the COSE item', 'v': f"h'{trailing.hex()}'", 'n': len(trailing)})
    return {'p': '', 'k': name, 'o': '', 'm': f'{len(cose) + len(trailing)} bytes as dumped by the SMAK_Appli console', 'c': kids}


def tlv_area(image, off, magic):
    got, total = struct.unpack_from('<HH', image, off)
    if got != magic:
        raise ValueError(f'Expected TLV info magic 0x{magic:04x} at {off}, found 0x{got:04x}')
    tlvs, pos = [], off + 4
    while pos < off + total:
        t, n = struct.unpack_from('<HH', image, pos)
        tlvs.append((t, image[pos + 4:pos + 4 + n]))
        pos += 4 + n
    if pos != off + total:
        raise ValueError('TLV area length mismatch')
    return total, tlvs


def expand(extract):
    """Header and TLV areas (encrypted payload omitted) -> image layout with a zero-filled payload slot."""
    _, _, hdr, _, size = struct.unpack_from('<IIHHI', extract)
    return extract[:hdr] + bytes(size) + extract[hdr:]


def image_facts(image):
    """MCUboot image header and TLV areas (payload left as packaged)."""
    magic, load, hdr, prot, size, flags, major, minor, rev, build = struct.unpack_from('<IIHHIIBBHI', image)
    if magic != IMAGE_MAGIC:
        raise ValueError(f'Not an MCUboot image: magic 0x{magic:08x}')
    prot_total, prot_tlvs = tlv_area(image, hdr + size, TLV_PROT_INFO_MAGIC)
    if prot_total != prot:
        raise ValueError('ih_protect_tlv_size differs from the protected TLV area')
    total, tlvs = tlv_area(image, hdr + size + prot, TLV_INFO_MAGIC)
    if hdr + size + prot + total != len(image):
        raise ValueError('Bytes after the TLV area')
    t = dict(tlvs)
    return dict(load=load, hdr=hdr, prot=prot, size=size, flags=flags, version=f'{major}.{minor}.{rev}+{build}',
                prot_tlvs=prot_tlvs, tlvs=tlvs, tlv_total=total, sha_tlv=t[0x10].hex(), pubkey=t[0x02], signature=t[0x22],
                signer_id=hashlib.sha256(t[0x02]).hexdigest(), boot_record=cbor2.loads(dict(prot_tlvs)[0x60]))


def measure(image, plaintext, name, pad=b'\x00'):
    """SMuRoT's NSPE measurement: SHA-256(header || plaintext || padding to ih_img_size || protected TLVs)."""
    f = image_facts(image)
    if len(plaintext) > f['size']:
        raise ValueError('Plaintext payload exceeds ih_img_size')
    measured = image[:f['hdr']] + plaintext + pad * (f['size'] - len(plaintext)) + image[f['hdr'] + f['size']:f['hdr'] + f['size'] + f['prot']]
    return {'name': name, 'sha256': hashlib.sha256(plaintext).hexdigest(), 'bytes': len(plaintext),
            'pad': f['size'] - len(plaintext), 'measured_bytes': len(measured), 'digest': hashlib.sha256(measured).hexdigest()}


def image_tree(image, name, plain, package_sha256):
    """plain: measure() output for the plaintext build file, which is not packaged (it embeds test private keys)."""
    f = image_facts(image)
    h = lambda b: f"h'{b.hex()}'"

    def leaf(path, key, value, n=None, m=None):
        node = {'p': path, 'k': key, 'v': value}
        if n:
            node['n'] = n
        if m:
            node['m'] = m
        return node

    def tlvs(path, items):
        out = []
        for t, v in items:
            p = f'{path}/0x{t:04x}'
            if t == 0x60:
                out.append(cbor_node(cbor2.loads(v), p, comment=f'{TLV_NAMES[t]}, {len(v)} bytes of CBOR') | {'k': f'0x{t:04x}'})
            else:
                out.append(leaf(p, f'0x{t:04x}', h(v), len(v), TLV_NAMES.get(t, 'unnamed type')))
        return out
    return {'p': '', 'o': '{', 'e': '}', 'm': f"repository view of {name}; plaintext {plain['name']} measured at build time", 'c': [
        leaf('/package_sha256', f'{name} SHA-256 (full file, recorded at capture)', package_sha256),
        leaf('/plaintext_sha256', f"{plain['name']} SHA-256 (not included here)", plain['sha256']),
        {'p': '/image_header', 'k': 'struct image_header', 'o': '{', 'e': '}', 'c': [
            leaf('/image_header/ih_magic', 'ih_magic', f'0x{IMAGE_MAGIC:08x}'),
            leaf('/image_header/ih_load_addr', 'ih_load_addr', f"0x{f['load']:08x}"),
            leaf('/image_header/ih_hdr_size', 'ih_hdr_size', str(f['hdr'])),
            leaf('/image_header/ih_protect_tlv_size', 'ih_protect_tlv_size', str(f['prot'])),
            leaf('/image_header/ih_img_size', 'ih_img_size', str(f['size'])),
            leaf('/image_header/ih_flags', 'ih_flags', f"0x{f['flags']:08x}"),
            leaf('/image_header/ih_ver', 'ih_ver', f['version'])]},
        leaf('/payload', 'payload in package file', f"{f['size']} bytes, encrypted (IMAGE_F_ENCRYPTED); not included here"),
        leaf('/plaintext', 'plaintext payload', f"{plain['bytes']} bytes + {plain['pad']} zero bytes to ih_img_size"),
        {'p': '/protected_tlvs', 'k': f"protected TLV area (it_magic 0x{TLV_PROT_INFO_MAGIC:04x})", 'o': '{', 'e': '}',
         'c': tlvs('/protected_tlvs', f['prot_tlvs'])},
        {'p': '/tlvs', 'k': f"TLV area (it_magic 0x{TLV_INFO_MAGIC:04x}, {f['tlv_total']} bytes)", 'o': '{', 'e': '}',
         'c': tlvs('/tlvs', f['tlvs'])},
        leaf('/measured_range', 'Measured range', f"header ‖ plaintext ‖ 0x00×{plain['pad']} ‖ protected TLVs = {plain['measured_bytes']} bytes"),
        leaf('/sha256', 'SHA-256(measured range), computed at build', plain['digest']),
        leaf('/signer_id', 'SHA-256(IMAGE_TLV_PUBKEY value)', f['signer_id'])]}


def xy(pub):
    from cryptography.hazmat.primitives import serialization
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()


def issuer_tree(recover, leaves, pinned, control_leaf, control_ca):
    """Candidates recovered from each leaf signature, their intersection, the pinned key, and the user-CA control.

    leaves: [(label, certificate)]; pinned: public key; control_*: certificate objects. `recover` is
    recover_issuer.recover from the research repository.
    """
    cn = lambda c: c.subject.rfc4514_string()
    sets = [(label, cert, sorted(recover(cert))) for label, cert in leaves]
    common = sorted(set.intersection(*(set(s) for _, _, s in sets)))
    ctrl = sorted(recover(control_leaf))
    ca = xy(control_ca.public_key())

    def cands(path, values):
        return {'p': path, 'k': 'candidates', 'o': '[', 'e': ']', 'c': [{'p': f'{path}/{i}', 'v': v, 'n': 65} for i, v in enumerate(values)]}
    kids = [{'p': f'/{key}', 'k': label, 'o': '{', 'e': '}', 'c': [
        {'p': f'/{key}/subject', 'k': 'subject', 'v': cn(cert)},
        {'p': f'/{key}/tbs_sha256', 'k': 'SHA-256(tbsCertificate)', 'v': hashlib.sha256(cert.tbs_certificate_bytes).hexdigest()},
        cands(f'/{key}/candidates', s)]} for key, (label, cert, s) in zip(('board_leaf', 'um3254_leaf'), sets)]
    kids += [cands('/intersection', common) | {'k': 'intersection'},
             {'p': '/pinned', 'k': 'recovered-issuer.pem (pinned trust input)', 'v': xy(pinned), 'n': 65},
             {'p': '/positive_control', 'k': 'positive control: DUA user leaf', 'o': '{', 'e': '}', 'c': [
                 {'p': '/positive_control/subject', 'k': 'subject', 'v': cn(control_leaf)},
                 cands('/positive_control/candidates', ctrl),
                 {'p': '/positive_control/st_user_ca', 'k': control_ca.subject.rfc4514_string() + ' key', 'v': ca, 'n': 65},
                 {'p': '/positive_control/member', 'k': 'ST user CA key among candidates', 'v': str(ca in ctrl).lower()}]}]
    return {'p': '', 'o': '{', 'e': '}', 'm': 'repository computation: ECDSA P-256 public-key recovery (recover_issuer.recover)', 'c': kids}
