"""Offline cryptographic replay of a Pixel v2 admission proof.

The caller selects policy pins and a raw revocation snapshot independently.
This does not establish a deployed cache, transaction inclusion, current
membership, process-key retention, or an installed phone image.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from common.dstack_admission import REQUEST_TYPE, REQUEST_TYPES


FAMILY = bytes.fromhex('4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b')
PACKAGE = b'com.edgetee.supervisor'
FRESH_DOMAIN = b'No-OEM Pixel image attest v2'
LINK_DOMAIN = b'No-OEM Pixel node image peer link v2'
ATTEST_OID = x509.ObjectIdentifier('1.3.6.1.4.1.11129.2.1.17')
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


@dataclass(frozen=True)
class PixelAdmission:
    context: bytes
    request_abi: bytes
    subject: bytes
    member_id: bytes
    node_public: bytes
    process_peer_public: bytes
    verified_boot_hash: bytes
    signing_cert_digest: bytes
    policy_digest: bytes


def _bytes(value: bytes | str, width: int | None, label: str) -> bytes:
    if isinstance(value, str):
        if not value.startswith('0x'):
            raise ValueError(label + ' must be 0x hex')
        try:
            value = bytes.fromhex(value[2:])
        except ValueError as exc:
            raise ValueError(label + ' invalid hex') from exc
    if not isinstance(value, bytes) or (width is not None and len(value) != width):
        raise ValueError(label + ' wrong width')
    return value


@dataclass(frozen=True)
class _Tlv:
    tag: bytes
    start: int
    end: int
    next: int


def _tlv(data: bytes, offset: int, bound: int) -> _Tlv:
    if offset >= bound:
        raise ValueError('truncated DER')
    start_tag = offset
    first = data[offset]
    offset += 1
    if first & 31 == 31:
        count = 0
        while True:
            if offset >= bound or count == 3:
                raise ValueError('invalid DER high tag')
            part = data[offset]
            if count == 0 and part & 127 == 0:
                raise ValueError('nonminimal DER high tag')
            offset += 1
            count += 1
            if not part & 128:
                if count == 1 and part & 127 < 31:
                    raise ValueError('nonminimal DER high tag')
                break
    tag = data[start_tag:offset]
    if offset >= bound:
        raise ValueError('truncated DER length')
    first_length = data[offset]
    offset += 1
    if first_length < 128:
        size = first_length
    else:
        width = first_length & 127
        if not 1 <= width <= 4 or offset + width > bound or data[offset] == 0:
            raise ValueError('invalid DER length')
        size = int.from_bytes(data[offset:offset + width], 'big')
        if size < 128 or (width > 1 and size < 1 << (8 * (width - 1))):
            raise ValueError('nonminimal DER length')
        offset += width
    if size > bound - offset:
        raise ValueError('DER child exceeds parent')
    return _Tlv(tag, offset, offset + size, offset + size)


def _children(data: bytes, parent: _Tlv) -> list[_Tlv]:
    out = []
    pos = parent.start
    while pos < parent.end:
        child = _tlv(data, pos, parent.end)
        out.append(child)
        pos = child.next
    return out


def _exact(data: bytes, tag: bytes) -> _Tlv:
    node = _tlv(data, 0, len(data))
    if node.tag != tag or node.next != len(data):
        raise ValueError('wrong or trailing DER')
    return node


def _value(data: bytes, node: _Tlv, tag: bytes) -> bytes:
    if node.tag != tag:
        raise ValueError('wrong DER tag')
    return data[node.start:node.end]


def _positive(data: bytes, node: _Tlv, tag: bytes = b'\x02') -> int:
    raw = _value(data, node, tag)
    if (not 1 <= len(raw) <= 8 or raw[0] & 128
            or len(raw) > 1 and raw[0] == 0 and not raw[1] & 128):
        raise ValueError('invalid positive DER integer')
    return int.from_bytes(raw, 'big')


def _one(data: bytes, parent: _Tlv, tag: bytes) -> _Tlv:
    children = _children(data, parent)
    if len(children) != 1 or children[0].tag != tag:
        raise ValueError('wrong DER wrapper')
    return children[0]


def _field(data: bytes, pos: int) -> tuple[bytes, int]:
    if pos + 2 > len(data):
        raise ValueError('truncated Pixel proof field')
    size = int.from_bytes(data[pos:pos + 2], 'big')
    pos += 2
    if not 1 <= size <= 8192 or pos + size > len(data):
        raise ValueError('invalid Pixel proof field length')
    return data[pos:pos + size], pos + size


def _proof(wire: bytes):
    if not 11 <= len(wire) <= 32768 or wire[0] != 2:
        raise ValueError('Pixel v2 proof required')
    request, pos = _field(wire, 1)
    peer, pos = _field(wire, pos)
    if len(request) != 448 or len(peer) != 65 or peer[0] != 4:
        raise ValueError('Pixel Request or peer point wrong width')
    chains = []
    for _ in range(2):
        if pos >= len(wire) or not 2 <= wire[pos] <= 8:
            raise ValueError('Pixel certificate chain count invalid')
        count = wire[pos]
        pos += 1
        chain = []
        for _ in range(count):
            cert, pos = _field(wire, pos)
            if len(cert) < 4 or cert[0] != 0x30:
                raise ValueError('invalid Pixel certificate field')
            chain.append(cert)
        if count != 4:
            raise ValueError('Pixel requires four certificates per chain')
        chains.append(chain)
    signatures = []
    for _ in range(3):
        sig, pos = _field(wire, pos)
        if len(sig) > 96:
            raise ValueError('Pixel link signature too long')
        signatures.append(sig)
    if pos != len(wire):
        raise ValueError('trailing Pixel proof bytes')
    return request, peer, chains[0], chains[1], signatures


def _point(raw: bytes, curve: ec.EllipticCurve = ec.SECP256R1()) -> ec.EllipticCurvePublicKey:
    width = 65 if isinstance(curve, ec.SECP256R1) else 97
    if len(raw) != width or raw[0] != 4:
        raise ValueError('wrong EC point profile')
    return ec.EllipticCurvePublicKey.from_encoded_point(curve, raw)


def _verify_p256(public: bytes, signature: bytes, message: bytes) -> None:
    if len(signature) > 96:
        raise ValueError('P-256 signature too long')
    r, s = utils.decode_dss_signature(signature)
    if utils.encode_dss_signature(r, s) != signature or not 0 < r < P256_ORDER or not 0 < s < P256_ORDER:
        raise ValueError('noncanonical P-256 signature')
    _point(public).verify(signature, message, ec.ECDSA(hashes.SHA256()))


def _cert_parts(der: bytes, *, leaf: bool):
    outer = _exact(der, b'\x30')
    outer_children = _children(der, outer)
    if len(outer_children) != 3 or [x.tag for x in outer_children] != [b'\x30', b'\x30', b'\x03']:
        raise ValueError('invalid X.509 certificate shape')
    tbs, algorithm, signature = outer_children
    sig_alg = der[tbs.next:algorithm.next]
    if sig_alg not in (bytes.fromhex('300a06082a8648ce3d040302'),
                       bytes.fromhex('300d06092a864886f70d01010b0500')):
        raise ValueError('unsupported certificate signature algorithm')
    if leaf and sig_alg != bytes.fromhex('300a06082a8648ce3d040302'):
        raise ValueError('Pixel leaf requires ECDSA-SHA256')
    bit = _value(der, signature, b'\x03')
    if not bit or bit[0] != 0:
        raise ValueError('invalid certificate signature bit string')
    body = _children(der, tbs)
    if len(body) != 8 or [x.tag for x in body] != [b'\xa0', b'\x02', b'\x30', b'\x30',
                                                 b'\x30', b'\x30', b'\x30', b'\xa3']:
        raise ValueError('unsupported X.509 TBS layout')
    if _positive(der, _one(der, body[0], b'\x02')) != 2:
        raise ValueError('X.509 version must be v3')
    if der[body[1].next:body[2].next] != sig_alg:
        raise ValueError('inner and outer signature algorithms differ')
    serial_raw = _value(der, body[1], b'\x02')
    if not 1 <= len(serial_raw) <= 21:
        raise ValueError('certificate serial wrong width')
    if serial_raw[0] == 0:
        if len(serial_raw) == 1 or not serial_raw[1] & 128:
            raise ValueError('nonminimal certificate serial')
        serial_raw = serial_raw[1:]
    elif serial_raw[0] & 128:
        raise ValueError('negative certificate serial')
    if len(serial_raw) > 20:
        raise ValueError('certificate serial too long')
    cert = x509.load_der_x509_certificate(der)
    spki = _children(der, body[6])
    if len(spki) != 2 or [x.tag for x in spki] != [b'\x30', b'\x03']:
        raise ValueError('invalid certificate SPKI')
    spki_alg = der[body[6].start:spki[0].next]
    allowed_spki = (bytes.fromhex('301306072a8648ce3d020106082a8648ce3d030107'),
                    bytes.fromhex('301006072a8648ce3d020106052b81040022'),
                    bytes.fromhex('300d06092a864886f70d0101010500'))
    if spki_alg not in allowed_spki or leaf and spki_alg != allowed_spki[0]:
        raise ValueError('unsupported certificate SPKI algorithm')
    bits = _value(der, spki[1], b'\x03')
    if not bits or bits[0] != 0:
        raise ValueError('invalid certificate SPKI bit string')
    point = bits[1:]
    if spki_alg == allowed_spki[0]:
        _point(point)
    elif spki_alg == allowed_spki[1]:
        _point(point, ec.SECP384R1())
    issuer_der = der[body[2].next:body[3].next]
    subject_der = der[body[4].next:body[5].next]
    validity_der = der[body[3].next:body[4].next]
    return cert, body, serial_raw, issuer_der, subject_der, validity_der


def _extensions(der: bytes, wrapper: _Tlv, *, leaf: bool) -> dict[bytes, tuple[bool, bytes]]:
    seq = _one(der, wrapper, b'\x30')
    out = {}
    known = {bytes.fromhex('0603551d13'), bytes.fromhex('0603551d0f')}
    if leaf:
        known.add(bytes.fromhex('060a2b06010401d679020111'))
    for extension in _children(der, seq):
        if extension.tag != b'\x30':
            raise ValueError('invalid X.509 extension')
        pieces = _children(der, extension)
        if len(pieces) not in (2, 3) or pieces[0].tag != b'\x06':
            raise ValueError('invalid X.509 extension shape')
        oid = der[extension.start:pieces[0].next]
        critical = len(pieces) == 3
        if critical and _value(der, pieces[1], b'\x01') != b'\xff':
            raise ValueError('invalid critical extension marker')
        raw = _value(der, pieces[-1], b'\x04')
        if (oid in out and oid in known) or (critical and oid not in known):
            raise ValueError('duplicate or unknown critical X.509 extension')
        if oid in known:
            out[oid] = (critical, raw)
    return out


def _validity(raw: bytes) -> tuple[datetime, datetime]:
    seq = _exact(raw, b'\x30')
    fields = _children(raw, seq)
    if len(fields) != 2:
        raise ValueError('invalid X.509 validity')
    def parse(field):
        value = raw[field.start:field.end]
        if field.tag == b'\x17' and len(value) == 13:
            year = int(value[:2]); year += 1900 if year >= 50 else 2000
            remainder = value[2:]
        elif field.tag == b'\x18' and len(value) == 15:
            year = int(value[:4]); remainder = value[4:]
        else:
            raise ValueError('unsupported X.509 time encoding')
        if remainder[-1:] != b'Z' or any(c < 48 or c > 57 for c in remainder[:-1]) or not 1970 <= year <= 9999:
            raise ValueError('invalid X.509 time')
        month, day, hour, minute, second = (int(remainder[i:i + 2]) for i in range(0, 10, 2))
        if second > 59:
            raise ValueError('invalid X.509 seconds')
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    before, after = map(parse, fields)
    if before > after:
        raise ValueError('inverted X.509 validity')
    return before, after


def _attestation(raw: bytes) -> dict:
    top = _exact(raw, b'\x30')
    fields = _children(raw, top)
    if len(fields) != 8 or [f.tag for f in fields] != [b'\x02', b'\x0a', b'\x02', b'\x0a',
                                                     b'\x04', b'\x04', b'\x30', b'\x30']:
        raise ValueError('invalid Android KeyDescription')
    if (_positive(raw, fields[0]) < 300 or _positive(raw, fields[1], b'\x0a') != 2
            or _positive(raw, fields[2]) < 300 or _positive(raw, fields[3], b'\x0a') != 2):
        raise ValueError('Android key is not StrongBox v300')
    challenge = _value(raw, fields[4], b'\x04')
    if not 1 <= len(challenge) <= 128:
        raise ValueError('Android challenge length invalid')
    app_items = _children(raw, fields[6])
    app_wrappers = [x for x in app_items if x.tag == bytes.fromhex('bf8545')]
    if len(app_wrappers) != 1:
        raise ValueError('Android package claim missing or duplicate')
    app_octet = _value(raw, _one(raw, app_wrappers[0], b'\x04'), b'\x04')
    app = _exact(app_octet, b'\x30')
    app_children = _children(app_octet, app)
    if len(app_children) != 2 or any(x.tag != b'\x31' for x in app_children):
        raise ValueError('invalid Android app ID')
    package = _one(app_octet, app_children[0], b'\x30')
    package_fields = _children(app_octet, package)
    if len(package_fields) != 2:
        raise ValueError('invalid Android package record')
    package_name = _value(app_octet, package_fields[0], b'\x04')
    _positive(app_octet, package_fields[1])
    signer = _value(app_octet, _one(app_octet, app_children[1], b'\x04'), b'\x04')
    if len(signer) != 32:
        raise ValueError('Android signer digest wrong width')
    hw = _children(raw, fields[7])
    selected = {b'\xa1': None, b'\xa2': None, b'\xa3': None, b'\xa5': None,
                b'\xaa': None, bytes.fromhex('bf853e'): None,
                bytes.fromhex('bf8377'): None, bytes.fromhex('bf8540'): None}
    for item in hw:
        if item.tag == bytes.fromhex('bf8545'):
            raise ValueError('Android app identity in hardware list')
        if item.tag in selected:
            if selected[item.tag] is not None:
                raise ValueError('duplicate Android hardware claim')
            selected[item.tag] = item
    if any(value is None for value in selected.values()):
        raise ValueError('Android hardware claim missing')
    for tag, expected in ((b'\xa2', 3), (b'\xa3', 256), (b'\xaa', 1),
                          (bytes.fromhex('bf853e'), 0)):
        if _positive(raw, _one(raw, selected[tag], b'\x02')) != expected:
            raise ValueError('Android key profile differs')
    for tag, expected in ((b'\xa1', 2), (b'\xa5', 4)):
        integer_set = _one(raw, selected[tag], b'\x31')
        values = [_positive(raw, child) for child in _children(raw, integer_set)]
        if values.count(expected) != 1:
            raise ValueError('Android purpose or digest missing')
    if _value(raw, _one(raw, selected[bytes.fromhex('bf8377')], b'\x05'), b'\x05'):
        raise ValueError('Android noAuthRequired malformed')
    root = _one(raw, selected[bytes.fromhex('bf8540')], b'\x30')
    root_fields = _children(raw, root)
    if len(root_fields) != 4 or [x.tag for x in root_fields] != [b'\x04', b'\x01', b'\x0a', b'\x04']:
        raise ValueError('Android root of trust malformed')
    boot_key = _value(raw, root_fields[0], b'\x04')
    locked = _value(raw, root_fields[1], b'\x01')
    state = _positive(raw, root_fields[2], b'\x0a')
    boot_hash = _value(raw, root_fields[3], b'\x04')
    if not boot_key or locked not in (b'\x00', b'\xff') or state > 3 or len(boot_hash) != 32:
        raise ValueError('Android root of trust invalid')
    return dict(challenge=challenge, package=package_name, signer=signer,
                boot_hash=boot_hash, locked=locked == b'\xff', state=state)


def _leaf(der: bytes):
    cert, body, serial, issuer_der, subject_der, validity_der = _cert_parts(der, leaf=True)
    if not isinstance(cert.public_key(), ec.EllipticCurvePublicKey) or not isinstance(cert.public_key().curve, ec.SECP256R1):
        raise ValueError('Pixel leaf key is not P-256')
    extensions = _extensions(der, body[7], leaf=True)
    usage_record = extensions.get(bytes.fromhex('0603551d0f'))
    if usage_record is None or not usage_record[0]:
        raise ValueError('Pixel leaf lacks critical key usage')
    usage_bits = _exact(usage_record[1], b'\x03')
    usage_raw = usage_record[1][usage_bits.start:usage_bits.end]
    if len(usage_raw) < 2 or usage_raw[0] > 7 or not usage_raw[1] & 128:
        raise ValueError('Pixel leaf lacks digitalSignature')
    if usage_raw[0] and usage_raw[-1] & ((1 << usage_raw[0]) - 1):
        raise ValueError('nonzero unused leaf key-usage bits')
    basic_record = extensions.get(bytes.fromhex('0603551d13'))
    if basic_record is not None:
        basic_seq = _exact(basic_record[1], b'\x30')
        basic_fields = _children(basic_record[1], basic_seq)
        if basic_fields and (len(basic_fields) != 1
                             or _value(basic_record[1], basic_fields[0], b'\x01') != b'\x00'):
            raise ValueError('Pixel leaf is CA')
    att_record = extensions.get(bytes.fromhex('060a2b06010401d679020111'))
    if att_record is None or att_record[0]:
        raise ValueError('Android attestation extension missing or critical')
    att = att_record[1]
    point = cert.public_key().public_bytes(serialization.Encoding.X962,
                                           serialization.PublicFormat.UncompressedPoint)
    return cert, serial, point, _attestation(att), issuer_der, subject_der, validity_der


def _ca(der: bytes):
    cert, body, serial, issuer_der, subject_der, validity_der = _cert_parts(der, leaf=False)
    key = cert.public_key()
    if not (isinstance(key, (ec.EllipticCurvePublicKey, rsa.RSAPublicKey))):
        raise ValueError('unsupported Pixel CA key')
    if isinstance(key, ec.EllipticCurvePublicKey) and not isinstance(key.curve, (ec.SECP256R1, ec.SECP384R1)):
        raise ValueError('unsupported Pixel CA curve')
    extensions = _extensions(der, body[7], leaf=False)
    basic_record = extensions.get(bytes.fromhex('0603551d13'))
    usage_record = extensions.get(bytes.fromhex('0603551d0f'))
    if basic_record is None or usage_record is None or not basic_record[0] or not usage_record[0]:
        raise ValueError('Pixel CA constraints differ')
    basic_seq = _exact(basic_record[1], b'\x30')
    basic_fields = _children(basic_record[1], basic_seq)
    if not basic_fields or _value(basic_record[1], basic_fields[0], b'\x01') != b'\xff':
        raise ValueError('Pixel CA flag missing')
    path_len = 2**256 - 1
    if len(basic_fields) == 2:
        raw_path = _value(basic_record[1], basic_fields[1], b'\x02')
        if not 1 <= len(raw_path) <= 2 or raw_path[0] & 128 or len(raw_path) == 2 and raw_path[0] == 0 and not raw_path[1] & 128:
            raise ValueError('invalid Pixel CA path length')
        path_len = int.from_bytes(raw_path, 'big')
    elif len(basic_fields) != 1:
        raise ValueError('invalid Pixel CA basic constraints')
    usage_bits = _exact(usage_record[1], b'\x03')
    usage_raw = usage_record[1][usage_bits.start:usage_bits.end]
    if len(usage_raw) < 2 or usage_raw[0] > 7 or not usage_raw[1] & 4:
        raise ValueError('Pixel CA lacks keyCertSign')
    if usage_raw[0] and usage_raw[-1] & ((1 << usage_raw[0]) - 1):
        raise ValueError('nonzero unused CA key-usage bits')
    return cert, serial, path_len, issuer_der, subject_der, validity_der


def _cert_signature(child: x509.Certificate, parent: x509.Certificate) -> None:
    key = parent.public_key()
    if not isinstance(child.signature_hash_algorithm, hashes.SHA256):
        raise ValueError('certificate signature hash differs')
    if isinstance(key, ec.EllipticCurvePublicKey):
        r, s = utils.decode_dss_signature(child.signature)
        if utils.encode_dss_signature(r, s) != child.signature:
            raise ValueError('noncanonical certificate ECDSA signature')
        key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    elif isinstance(key, rsa.RSAPublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError('unsupported issuer key')


def _chain(chain: list[bytes], *, old_root_hash: bytes, new_root_hash: bytes,
           cache_records: dict[bytes, tuple[bytes, bytes]],
           snapshot_revoked: frozenset[str], onchain_revoked: frozenset[bytes], at: datetime):
    hashes_ = [keccak(cert) for cert in chain]
    old = hashes_[3] == old_root_hash
    if not old and hashes_[3] != new_root_hash:
        raise ValueError('Pixel root differs from selected issuer cache')
    if cache_records.get(hashes_[1]) != (hashes_[2], hashes_[3]):
        raise ValueError('Pixel chain differs from selected issuer cache parents')
    leaf, leaf_serial, point, facts, leaf_issuer, _, leaf_validity = _leaf(chain[0])
    ca1, serial1, path1, ca1_issuer, ca1_subject, ca1_validity = _ca(chain[1])
    ca2, serial2, path2, ca2_issuer, ca2_subject, ca2_validity = _ca(chain[2])
    root, root_serial, root_path, root_issuer, root_subject, root_validity = _ca(chain[3])
    if not isinstance(ca1.public_key(), ec.EllipticCurvePublicKey) or not isinstance(ca1.public_key().curve, ec.SECP256R1):
        raise ValueError('Pixel tier1 issuer is not P-256')
    if path1 < 0 or path2 < 1 or root_path < 2:
        raise ValueError('Pixel CA path length differs')
    if root_subject != root_issuer or ca2_issuer != root_subject or ca1_issuer != ca2_subject or leaf_issuer != ca1_subject:
        raise ValueError('Pixel issuer names differ')
    if any(serial in onchain_revoked or format(int.from_bytes(serial, 'big'), 'x') in snapshot_revoked
           for serial in (leaf_serial, serial1, serial2, root_serial)):
        raise ValueError('Pixel certificate serial revoked')
    for child, parent in ((leaf, ca1), (ca1, ca2), (ca2, root)):
        _cert_signature(child, parent)
    # Tier registration checks a new root at registration time. The cache
    # retains only its serial and hash, so proof-time trust does not recheck
    # root validity. Historical factory certificates skip time checks.
    _validity(ca1_validity)
    _validity(ca2_validity)
    _validity(root_validity)
    if not old:
        for raw in (leaf_validity, ca1_validity, ca2_validity):
            before, after = _validity(raw)
            if not before <= at <= after:
                raise ValueError('Pixel certificate outside selected time')
    return point, facts


def verify_pixel_admission_proof(
    proof: bytes | str, *, expected_context: bytes | str,
    application: bytes | str, adapter: bytes | str, policy_digest: bytes | str,
    boot_hash: bytes | str, signing_cert_digest: bytes | str,
    old_root_hash: bytes | str, new_root_hash: bytes | str,
    cache_records: dict[bytes | str, tuple[bytes | str, bytes | str]],
    revocation_snapshot: bytes, revocation_snapshot_sha256: bytes | str,
    observed_at: datetime, onchain_revoked_serials: tuple[bytes | str, ...] = (),
    expected_request_abi: bytes | str | None = None,
    expected_member_id: bytes | str | None = None,
) -> PixelAdmission:
    """Replay proof cryptography under independently selected policy inputs.

    Cache deployment/state, snapshot provenance and finalized member state are
    separate gates. `cache_records` and `onchain_revoked_serials` must
    come from the selected immutable cache at the selected chain checkpoint.
    """
    wire = _bytes(proof, None, 'Pixel proof')
    context = _bytes(expected_context, 32, 'expected context')
    app = _bytes(application, 20, 'application')
    adapter = _bytes(adapter, 20, 'adapter')
    policy = _bytes(policy_digest, 32, 'policy digest')
    boot = _bytes(boot_hash, 32, 'boot hash')
    signer = _bytes(signing_cert_digest, 32, 'APK signer digest')
    old_root = _bytes(old_root_hash, 32, 'old root hash')
    new_root = _bytes(new_root_hash, 32, 'new root hash')
    snapshot_pin = _bytes(revocation_snapshot_sha256, 32, 'revocation snapshot hash')
    if not all(any(v) for v in (context, app, adapter, policy, boot, signer, old_root, snapshot_pin)) or old_root == new_root:
        raise ValueError('independent Pixel policy pins missing')
    if not isinstance(observed_at, datetime) or observed_at.tzinfo is None:
        raise ValueError('selected UTC observation time required')
    at = observed_at.astimezone(timezone.utc)
    if not isinstance(revocation_snapshot, bytes) or hashlib.sha256(revocation_snapshot).digest() != snapshot_pin:
        raise ValueError('revocation snapshot bytes differ from selected hash')
    try:
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate revocation snapshot serial')
                result[key] = value
            return result
        snapshot = json.loads(revocation_snapshot, object_pairs_hook=unique)
        if not isinstance(snapshot, dict):
            raise ValueError()
        if set(snapshot) == {'entries'}:
            entries = snapshot['entries']
            if not isinstance(entries, dict) or not entries:
                raise ValueError()
            if any(not isinstance(item, dict) or item.get('status') not in ('REVOKED', 'SUSPENDED')
                   for item in entries.values()):
                raise ValueError()
            serials = [format(int(key, 16), 'x') for key in entries
                       if isinstance(key, str) and key and
                       all(char in '0123456789abcdefABCDEF' for char in key)]
            if len(serials) != len(entries):
                raise ValueError()
        else:
            serials = [format(int(key.lower().removeprefix('0x'), 16), 'x')
                       for key in snapshot]
        revoked = frozenset(serials)
        if len(revoked) != len(serials):
            raise ValueError()
        if any(not serial or len(serial) > 40 or any(c not in '0123456789abcdef' for c in serial) for serial in revoked):
            raise ValueError()
    except Exception as exc:
        raise ValueError('invalid selected revocation snapshot') from exc
    onchain_revoked = frozenset(_bytes(serial, None, 'on-chain revoked serial')
                                for serial in onchain_revoked_serials)
    if not isinstance(cache_records, dict):
        raise ValueError('selected issuer cache records required')
    records = {_bytes(k, 32, 'tier1 hash'):
               (_bytes(v[0], 32, 'tier2 hash'), _bytes(v[1], 32, 'root hash'))
               for k, v in cache_records.items()}
    request, peer, node_chain, image_chain, signatures = _proof(wire)
    if expected_request_abi is not None and request != _bytes(expected_request_abi, 448, 'selected Request ABI'):
        raise ValueError('Pixel proof Request differs from selected Request')
    _point(peer)
    try:
        values = abi_decode(REQUEST_TYPES, request)
        if abi_encode(REQUEST_TYPES, values) != request:
            raise ValueError('noncanonical Pixel Request ABI')
    except Exception as exc:
        raise ValueError('invalid Pixel Request ABI') from exc
    category = keccak(abi_encode(['uint256', 'bytes32', 'bytes32'], [1, FAMILY, policy]))
    if values[1] != category or values[4] != keccak(peer):
        raise ValueError('Pixel Request category or process peer hash differs')
    computed = keccak(abi_encode(['string', 'uint256', 'address', REQUEST_TYPE],
                                ['NO_OEM_APPLICATION_V1', 11155111, '0x' + app.hex(), values]))
    if computed != context:
        raise ValueError('Pixel Request context differs')
    try:
        node_point, node = _chain(node_chain, old_root_hash=old_root, new_root_hash=new_root,
                                  cache_records=records, snapshot_revoked=revoked,
                                  onchain_revoked=onchain_revoked, at=at)
        image_point, image = _chain(image_chain, old_root_hash=old_root, new_root_hash=new_root,
                                    cache_records=records, snapshot_revoked=revoked,
                                    onchain_revoked=onchain_revoked, at=at)
    except Exception as exc:
        raise ValueError('Pixel certificate chain or attestation invalid') from exc
    if (node['challenge'] != boot.hex().encode() + b'/1/yellow' or not node['locked']
            or node['state'] != 1 or node['boot_hash'] != boot or node['signer'] != signer
            or node['package'] != PACKAGE or not image['locked'] or image['state'] != 1
            or image['boot_hash'] != boot or image['signer'] != signer or image['package'] != PACKAGE):
        raise ValueError('Pixel signed boot, package or signer policy differs')
    fresh = keccak(FRESH_DOMAIN + (11155111).to_bytes(32, 'big') + app + adapter + context + peer)
    if image['challenge'] != fresh:
        raise ValueError('Pixel fresh image challenge differs')
    link = (LINK_DOMAIN + (11155111).to_bytes(32, 'big') + app + adapter + context
            + node_point + image_point + peer + boot)
    try:
        for key, signature in zip((node_point, image_point, peer), signatures):
            _verify_p256(key, signature, link)
    except Exception as exc:
        raise ValueError('Pixel node/image/peer link signature invalid') from exc
    subject = keccak(node_point)
    member_id = keccak(abi_encode(['bytes32', 'bytes32'], [category, subject]))
    if expected_member_id is not None and member_id != _bytes(expected_member_id, 32, 'member ID'):
        raise ValueError('Pixel member ID differs from selected run')
    return PixelAdmission(context, request, subject, member_id, node_point, peer, boot, signer, policy)
