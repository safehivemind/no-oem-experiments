"""Repository decoders for the STM32U385 browser (not official STMicroelectronics decoders).

cose_tree: COSE_Sign1 bytes -> node tree in CBOR diagnostic notation (RFC 8949 §8,
  with << >> for bstr-wrapped CBOR). Map keys keep their numeric labels; comments
  carry the claim names from stm32u3-dua/PROTOCOL.md §2, which the responder firmware
  (firmware-eat/app/Src/main.c build_eat_payload) implements.
openssl_tree, diag_text, seg: shared helpers from tree.py.
pack2_tree: 512-byte PACK2 system-flash dump -> fields at the offsets defined in
  ST's stm32u385xx.h; bytes without an ST offset definition are shown as ranges.
image_tree: measured firmware prefix + `arm-none-eabi-nm` lines -> the range that
  main.c measure_firmware() hashes, and its SHA-256.
A node is {p: path, k: key, v: scalar | c: children, o/e: open/close, m: comment, n: bytes}.
"""
import hashlib
import json
import re

import cbor2

from tree import diag_text, openssl_tree, seg  # noqa: F401  (shared helpers in ../common)

CLAIM_NAMES = {10: 'EAT nonce', 256: 'UEID / instance', 396: 'SW components', -75000: 'PSA profile'}
SWC_NAMES = {1: 'type', 2: 'measurement'}
COSE_POSITIONS = ('protected', 'unprotected', 'payload', 'signature')
FLASH_BASE = 0x08000000


def cbor_node(value, path, key=None, comment=None):
    node = {'p': path}
    if key is not None:
        node['k'] = str(key) if isinstance(key, int) else json.dumps(key)
    if comment:
        node['m'] = comment
    names = CLAIM_NAMES if path == '/2' else SWC_NAMES if re.fullmatch(r'/2/396/\d+', path) else {}
    if isinstance(value, dict):
        node.update(o='{', e='}', c=[cbor_node(v, f'{path}/{seg(k)}', k, names.get(k)) for k, v in value.items()])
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
    items = []
    for i, (name, item) in enumerate(zip(COSE_POSITIONS, tag.value)):
        if i in (0, 2):
            node = cbor_node(cbor2.loads(item), f'/{i}', comment=f'{name}: bstr .cbor, {len(item)} bytes')
            node['o'], node['e'] = '<<' + node['o'], node['e'] + '>>'
        else:
            node = cbor_node(item, f'/{i}', comment=name)
        items.append(node)
    return {'p': '', 'o': '18([', 'e': '])', 'm': 'COSE_Sign1', 'c': items}


# (record, PUB_KEY, SIGN, SERIAL offsets) from stm32u385xx.h CERT_ST_DUA_USER_{FU,LU}_{PUB_KEY,SIGN,SERIAL}_OFFSET.
PACK2_FIELDS = [('DUA_USER_FU', 12, 76, 140), ('DUA_USER_LU', 162, 226, 290)]


def leaf(path, key, value, n=None, m=None):
    node = {'p': path, 'k': key, 'v': value}
    if n:
        node['n'] = n
    if m:
        node['m'] = m
    return node


def pack2_tree(raw, name):
    if len(raw) != 0x200:
        raise ValueError('PACK2 dump must be 512 bytes')
    h = lambda a, b: f"h'{raw[a:b].hex()}'"
    kids, pos = [], 0
    for key, pub, sig, serial in PACK2_FIELDS:
        if pub - 12 != pos:
            raise ValueError('Unexpected PACK2 layout')
        kids.append({'p': f'/{key}', 'k': key, 'o': '{', 'e': '}', 'c': [
            leaf(f'/{key}/undefined', f'[0x{pos:03x}, 0x{pub:03x})', h(pos, pub), pub - pos, 'no offset defined in stm32u385xx.h'),
            leaf(f'/{key}/PUB_KEY', f'PUB_KEY @0x{pub:03x}', h(pub, pub + 64), 64, 'X || Y'),
            leaf(f'/{key}/SIGN', f'SIGN @0x{sig:03x}', h(sig, sig + 64), 64, 'r || s'),
            leaf(f'/{key}/SERIAL', f'SERIAL @0x{serial:03x}', h(serial, serial + 10), 10)]})
        pos = serial + 10
    fill = raw[pos:0x1fc]
    if set(fill) != {0xfe}:
        raise ValueError('Expected 0xfe fill after the LU record')
    kids += [leaf('/fill', f'[0x{pos:03x}, 0x1fc)', f"{len(fill)} bytes, all 0xfe"),
             leaf('/tail', '[0x1fc, 0x200)', h(0x1fc, 0x200), 4, 'no offset defined in stm32u385xx.h')]
    return {'p': '', 'o': '{', 'e': '}', 'm': f'repository view of {name} @ CERT_CHIP_PACK2_ADDR 0x0BF9FC00', 'c': kids}


NM_LINE = re.compile(r'^([0-9a-f]{8}) ([A-Za-z]) (\S+)$')


def symbols(nm_text):
    return {m.group(3): int(m.group(1), 16) for m in map(NM_LINE.match, nm_text.splitlines()) if m}


def image_facts(prefix, nm_text):
    s = symbols(nm_text)
    end = s['_sidata'] + (s['_edata'] - s['_sdata'])
    if len(prefix) != end - FLASH_BASE:
        raise ValueError('Packaged prefix length differs from the image_end computed from the ELF symbols')
    if end > s['__wrapped_keys_start__']:
        raise ValueError('Measured range overlaps the wrapped-key region')
    return dict(symbols=s, end=end, digest=hashlib.sha256(prefix).hexdigest())


def image_tree(prefix, nm_text, full_sha256):
    f = image_facts(prefix, nm_text)
    s = f['symbols']
    return {'p': '', 'o': '{', 'e': '}', 'm': 'repository view of attest.elf / attest.bin (build 2026-06-04 21:23 EDT)', 'c': [
        leaf('/attest_bin', 'attest.bin SHA-256 (whole file, not packaged)', full_sha256),
        {'p': '/symbols', 'k': 'arm-none-eabi-nm attest.elf', 'o': '{', 'e': '}', 'c': [
            leaf(f'/symbols/{k}', k, f'0x{s[k]:08x}') for k in ('_sidata', '_sdata', '_edata', '__wrapped_keys_start__')]},
        leaf('/image_end', 'img_end = _sidata + (_edata - _sdata)', f"0x{f['end']:08x}"),
        leaf('/measured_range', 'Measured range [0x08000000, img_end)', f"[0x{FLASH_BASE:08x}, 0x{f['end']:08x}) {len(prefix)} bytes"),
        leaf('/sha256', 'SHA-256(measured range)', f['digest']),
        leaf('/wrapped_keys', '.wrapped_keys', f"0x{s['__wrapped_keys_start__']:08x}, outside the measured range; not packaged")]}
