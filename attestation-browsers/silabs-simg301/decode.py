"""Repository decoders for the SiMG301 browser (not official Silicon Labs decoders).

cose_tree: COSE_Sign1 bytes -> node tree in CBOR diagnostic notation (RFC 8949 §8,
  with << >> for bstr-wrapped CBOR). Map keys keep their numeric labels; comments
  carry the claim names printed by the Simplicity SDK se_manager_attestation example.
openssl_tree: `openssl x509 -text -noout` output -> node tree (indentation nesting).
image_tree: signed Simplicity Commander S-record -> ApplicationProperties_t fields,
  measured range, SHA-256, and appended signature.
A node is {p: path, k: key, v: scalar | c: children, o/e: open/close, m: comment, n: bytes}.
"""
import hashlib
import json
import re
import struct

import cbor2

from tree import diag_text, openssl_tree, seg  # noqa: F401  (shared helpers in ../common)

# Names printed by app/common/example/se_manager_attestation/app_se_manager_attestation.c (SDK 2025.6.3).
CLAIM_NAMES = {-75000: 'ARM PSA Profile ID', -75001: 'ARM PSA Partition ID', -75002: 'ARM PSA Lifecycle',
               -75003: 'ARM PSA Implementation ID', -75004: 'ARM PSA Boot seed',
               -75006: 'ARM PSA Software components', -75008: 'ARM PSA Nonce',
               -75009: 'ARM PSA / IETF EAT UEID', -76000: 'SE Status', -76001: 'OTP Configuration',
               -76002: 'OTP MCU Boot key', -76003: 'OTP MCU Auth key', -76004: 'Current applied tamper settings'}
COSE_POSITIONS = ('protected', 'unprotected', 'payload', 'signature')
APP_PROPERTIES_MAGIC = bytes.fromhex('13b779fac925ddb7adf3cfe0f1b614b8')


def cbor_node(value, path, key=None, comment=None):
    node = {'p': path}
    if key is not None:
        node['k'] = str(key) if isinstance(key, int) else json.dumps(key)
    if comment:
        node['m'] = comment
    if isinstance(value, dict):
        node.update(o='{', e='}', c=[cbor_node(v, f'{path}/{seg(k)}', k, CLAIM_NAMES.get(k) if path in ('/2',) else None)
                                     for k, v in value.items()])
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


def cose_tree(raw):
    tag = cbor2.loads(raw)
    if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18 or not isinstance(tag.value, list) or len(tag.value) != 4:
        raise ValueError('Expected tagged COSE_Sign1 (tag 18, four-element array)')
    if cbor2.dumps(tag) != raw:
        raise ValueError('Token is not in the canonical encoding this decoder re-serializes; refusing to normalize')
    protected, unprotected, payload, signature = tag.value
    items = []
    for i, (name, item) in enumerate(zip(COSE_POSITIONS, (protected, unprotected, payload, signature))):
        if i in (0, 2):
            node = cbor_node(cbor2.loads(item), f'/{i}', comment=f'{name}: bstr .cbor, {len(item)} bytes')
            node['o'], node['e'] = '<<' + node['o'], node['e'] + '>>'
        else:
            node = cbor_node(item, f'/{i}', comment=name)
        items.append(node)
    return {'p': '', 'o': '18([', 'e': '])', 'm': 'COSE_Sign1', 'c': items}


def load_s37(data):
    """Return (base address, contiguous bytes) from Motorola S-records; gaps are errors."""
    mem = {}
    for line in data.decode().splitlines():
        if line[:2] in ('S1', 'S2', 'S3'):
            rec = bytes.fromhex(line[2:])
            if sum(rec) & 0xff != 0xff:
                raise ValueError('S-record checksum error')
            width = {'S1': 2, 'S2': 3, 'S3': 4}[line[:2]]
            addr = int.from_bytes(rec[1:1 + width], 'big')
            for i, b in enumerate(rec[1 + width:-1]):
                if mem.setdefault(addr + i, b) != b:
                    raise ValueError('Overlapping S-record data')
    lo, hi = min(mem), max(mem) + 1
    if len(mem) != hi - lo:
        raise ValueError('Image has gaps; refusing to fill them')
    return lo, bytes(mem[a] for a in range(lo, hi))


def image_facts(data):
    base, img = load_s37(data)
    if img.count(APP_PROPERTIES_MAGIC) != 1:
        raise ValueError('Expected exactly one ApplicationProperties_t magic')
    off = img.index(APP_PROPERTIES_MAGIC)
    struct_version, sig_type, sig_loc, app_type, app_version, caps = struct.unpack_from('<6I', img, off + 16)
    end = sig_loc - base
    if end + 64 != len(img):
        raise ValueError('Signature location is not the final 64 bytes of the image')
    return dict(base=base, image=img, props_offset=off, struct_version=struct_version, sig_type=sig_type,
                sig_loc=sig_loc, app_type=app_type, app_version=app_version, capabilities=caps,
                product_id=img[off + 40:off + 56], measured=img[:end], signature=img[end:],
                digest=hashlib.sha256(img[:end]).hexdigest())


def image_tree(data, name):
    f = image_facts(data)
    h = lambda b: f"h'{b.hex()}'"
    props = [('magic', h(APP_PROPERTIES_MAGIC), 16), ('structVersion', f"0x{f['struct_version']:08x}", None),
             ('signatureType', str(f['sig_type']), None), ('signatureLocation', f"0x{f['sig_loc']:08x}", None),
             ('app.type', f"0x{f['app_type']:08x}", None), ('app.version', str(f['app_version']), None),
             ('app.capabilities', str(f['capabilities']), None), ('app.productId', h(f['product_id']), 16)]
    at = f"0x{f['base'] + f['props_offset']:08x}"

    def leaf(path, key, value, n=None):
        node = {'p': path, 'k': key, 'v': value}
        if n:
            node['n'] = n
        return node
    return {'p': '', 'o': '{', 'e': '}', 'm': f'repository view of {name}', 'c': [
        leaf('/file_sha256', 'S-record file SHA-256', hashlib.sha256(data).hexdigest()),
        leaf('/flash_base', 'Flash base (lowest S-record address)', f"0x{f['base']:08x}"),
        leaf('/image_bytes', 'Contiguous image bytes', str(len(f['image']))),
        {'p': '/ApplicationProperties_t', 'k': f'ApplicationProperties_t @ {at}', 'o': '{', 'e': '}',
         'c': [leaf(f'/ApplicationProperties_t/{k}', k, v, n) for k, v, n in props]},
        leaf('/measured_range', 'Measured range [flash base, signatureLocation)',
             f"[0x{f['base']:08x}, 0x{f['sig_loc']:08x}) {len(f['measured'])} bytes"),
        leaf('/sha256', 'SHA-256(measured range)', f['digest']),
        leaf('/signature', 'Appended ECDSA P-256 signature r||s', h(f['signature']), 64)]}


def se_status(claim):
    """-76000 read as ten big-endian words with the sl_se_get_status layout (repository interpretation)."""
    if len(claim) != 40:
        raise ValueError('Expected 40-byte SE status claim')
    w = struct.unpack('>10I', claim)
    return {'boot_status': w[4], 'se_fw_version': w[5] & 0xffffff, 'host_fw_version': w[6], 'debug_word': w[7],
            'debug_port_lock_applied': bool(w[7] & 1), 'device_erase_enabled': bool(w[7] & 2),
            'secure_debug_enabled': bool(w[7] & 4), 'secure_boot_enabled': (w[8] & 1) == 1 and (w[8] & ~1) == 0,
            'rom_revision': w[9] & 0xff, 'otp_patch_sequence': (w[9] >> 8) & 0xff, 'words': [f'{x:08x}' for x in w]}


def otp_flags(claim):
    """-76001 mcu_settings_flags read little-endian as in sl_se_read_otp (repository interpretation)."""
    if len(claim) != 24:
        raise ValueError('Expected 24-byte OTP configuration claim')
    flags = int.from_bytes(claim[:4], 'little')
    return {'mcu_settings_flags': f'0x{flags:08x}', 'SECURE_BOOT_ENABLE': bool(flags >> 16 & 1),
            'SECURE_BOOT_VERIFY_CERTIFICATE': bool(flags >> 17 & 1), 'SECURE_BOOT_ANTI_ROLLBACK': bool(flags >> 18 & 1)}


RAW_TOKEN = re.compile(r'^Raw token:\r?\n([0-9a-f]+)\r?$', re.M)


def session_tokens(log):
    """Raw token hex lines printed by the SDK example, in log order."""
    return [bytes.fromhex(h) for h in RAW_TOKEN.findall(log)]
