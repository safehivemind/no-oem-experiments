"""Offline replay of the frozen SilabsAdmissionV1 proof and Request binding.

This validates supplied proof bytes against independently selected constructor
pins. It does not establish transaction inclusion, a retained firmware peer key,
or a current member decision.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from common.dstack_admission import REQUEST_TYPE, REQUEST_TYPES


@dataclass(frozen=True)
class Admission:
    context: bytes
    subject: bytes
    member_id: bytes
    leaf_public: bytes
    firmware_measurement: bytes
    lifecycle: int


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


def _p256(cert: x509.Certificate) -> bytes:
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('certificate key is not P-256')
    return key.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.UncompressedPoint)


def _claims(payload: bytes, context: bytes, ar: bytes, lifecycle: int) -> None:
    """Mirror SilabsVerifierStrict._claims/_components/_skip on signed bytes."""
    def head(pos):
        if pos >= len(payload):
            raise ValueError('truncated EAT CBOR')
        marker = payload[pos]
        major, ai = marker >> 5, marker & 31
        pos += 1
        if ai < 24:
            return major, ai, pos
        width = {24: 1, 25: 2, 26: 4}.get(ai)
        if width is None or pos + width > len(payload):
            raise ValueError('unsupported EAT CBOR head')
        value = int.from_bytes(payload[pos:pos + width], 'big')
        if value < 24 or (width == 2 and value <= 255) or (width == 4 and value <= 65535):
            raise ValueError('nonminimal EAT CBOR head')
        return major, value, pos + width

    def skip(pos, depth):
        if depth > 8:
            raise ValueError('EAT CBOR nesting exceeds contract bound')
        major, size, pos = head(pos)
        if major in (0, 1, 7):
            return pos
        if major in (2, 3):
            if pos + size > len(payload):
                raise ValueError('truncated EAT CBOR value')
            return pos + size
        if major in (4, 5):
            count = size * (2 if major == 5 else 1)
            if count > 64:
                raise ValueError('EAT CBOR container exceeds contract bound')
            for _ in range(count):
                pos = skip(pos, depth + 1)
            return pos
        raise ValueError('unsupported EAT CBOR type')

    def signed_key(pos):
        major, size, pos = head(pos)
        if major > 1 or size > 0xffffffff:
            raise ValueError('EAT claim key must be integer')
        return (size if major == 0 else -1 - size), pos

    def value_bytes(pos, major_expected):
        major, size, pos = head(pos)
        if major != major_expected or pos + size > len(payload):
            raise ValueError('EAT claim has wrong byte/text type')
        return payload[pos:pos + size], pos + size

    def components(pos):
        major, count, pos = head(pos)
        if major != 4 or count > 8:
            raise ValueError('EAT components exceed contract bound')
        found_ar = found_pr = False
        measured_ar = bytes(32)
        for _ in range(count):
            major, fields, pos = head(pos)
            if major != 5 or fields > 12:
                raise ValueError('EAT component map exceeds contract bound')
            name = digest = None
            for _ in range(fields):
                key, pos = signed_key(pos)
                if key == 1:
                    if name is not None:
                        raise ValueError('duplicate EAT component name')
                    name, pos = value_bytes(pos, 3)
                elif key == 2:
                    if digest is not None:
                        raise ValueError('duplicate EAT component hash')
                    digest, pos = value_bytes(pos, 2)
                    if len(digest) != 32:
                        raise ValueError('EAT component hash wrong width')
                else:
                    pos = skip(pos, 0)
            if name is not None and keccak(name) == keccak(b'ARoT') and digest is not None:
                if found_ar:
                    raise ValueError('duplicate EAT ARoT')
                found_ar, measured_ar = True, digest
            elif name is not None and keccak(name) == keccak(b'PRoT') and digest is not None:
                if found_pr:
                    raise ValueError('duplicate EAT PRoT')
                found_pr = True
        return found_ar, measured_ar, pos

    major, count, pos = head(0)
    if major != 5 or count > 32:
        raise ValueError('EAT top map exceeds contract bound')
    nonce = measured_ar = None
    observed_lifecycle = None
    seen_components = False
    for _ in range(count):
        key, pos = signed_key(pos)
        if key == -75008:
            if nonce is not None:
                raise ValueError('duplicate EAT nonce')
            nonce, pos = value_bytes(pos, 2)
            if len(nonce) not in (32, 48, 64):
                raise ValueError('EAT nonce wrong width')
        elif key == -75002:
            if observed_lifecycle is not None:
                raise ValueError('duplicate EAT lifecycle')
            major, observed_lifecycle, pos = head(pos)
            if major != 0 or observed_lifecycle > 0xffffffff:
                raise ValueError('EAT lifecycle wrong type')
        elif key == -75006:
            if seen_components:
                raise ValueError('duplicate EAT components')
            seen_components = True
            found_ar, measured_ar, pos = components(pos)
            if not found_ar:
                raise ValueError('EAT ARoT missing')
        else:
            pos = skip(pos, 0)
    if pos != len(payload) or nonce is None or observed_lifecycle is None or not seen_components:
        raise ValueError('EAT required claims missing or trailing CBOR')
    if nonce != context:
        raise ValueError('EAT nonce differs from exact Request context')
    if observed_lifecycle != lifecycle:
        raise ValueError('EAT lifecycle differs from selected policy')
    if measured_ar != ar:
        raise ValueError('EAT ARoT differs from selected firmware')


def request_valid_until(request_abi: bytes | str) -> int:
    """Request.validUntil: the latest time the signed EAT nonce could be accepted."""
    return abi_decode(REQUEST_TYPES, _bytes(request_abi, None, 'Request ABI'))[6]


def verify_admission_proof(proof: bytes | str, *, expected_context: bytes | str,
                           application: bytes | str, category: bytes | str,
                           root_fingerprint: bytes | str, firmware_measurement: bytes | str,
                           lifecycle: int, evidence_time: int,
                           request_abi: bytes | str | None = None,
                           session_public: bytes | str | None = None,
                           expected_member_id: bytes | str | None = None) -> Admission:
    """Verify ABI proof, signed EAT, and optional exact Join Request/session key.

    `request_abi` and `session_public` must be paired. Their match demonstrates
    capture consistency under the measured firmware's admission rule, not that
    the private peer key survived or that DemoV1 executed the Request.
    Beyond the frozen contract, the chain must link issuer to subject, every
    non-leaf certificate must carry BasicConstraints CA=true, and every
    certificate must be valid at `evidence_time` (Unix seconds). `lifecycle`
    must be a PSA SECURED value (0x30xx) and equal the signed EAT lifecycle.
    """
    proof = _bytes(proof, None, 'proof')
    context = _bytes(expected_context, 32, 'context')
    app = _bytes(application, 20, 'application')
    category = _bytes(category, 32, 'category')
    root_pin = _bytes(root_fingerprint, 32, 'root fingerprint')
    ar = _bytes(firmware_measurement, 32, 'firmware measurement')
    if (not all((any(context), any(app), any(category), any(root_pin), any(ar))) or
            type(lifecycle) is not int or lifecycle & 0xffffff00 != 0x3000):
        raise ValueError('independent production adapter pins missing')
    if len(proof) == 0 or len(proof) > 32768:
        raise ValueError('proof outside DemoV1 length bound')
    try:
        parts = abi_decode(['bytes'] * 6, proof)
        if abi_encode(['bytes'] * 6, parts) != proof:
            raise ValueError('noncanonical adapter proof ABI')
    except Exception as exc:
        raise ValueError('invalid or noncanonical adapter proof ABI') from exc
    leaf_der, batch_der, factory_der, root_der, payload, signature = parts
    if hashlib.sha256(root_der).digest() != root_pin:
        raise ValueError('root fingerprint differs from selected adapter')
    try:
        certs = [x509.load_der_x509_certificate(raw)
                 for raw in (leaf_der, batch_der, factory_der, root_der)]
        for i in range(3):
            child, parent = certs[i:i + 2]
            if not isinstance(child.signature_hash_algorithm, hashes.SHA256):
                raise ValueError('certificate signature algorithm differs')
            parent.public_key().verify(child.signature, child.tbs_certificate_bytes,
                                       ec.ECDSA(hashes.SHA256()))
        public = _p256(certs[0])
        for cert in certs[1:]:
            _p256(cert)
    except Exception as exc:
        raise ValueError('invalid Silicon Labs certificate chain') from exc
    if type(evidence_time) is not int:
        raise ValueError('evidence time must be Unix seconds')
    when = datetime.fromtimestamp(evidence_time, timezone.utc)
    for i, cert in enumerate(certs):
        if cert.issuer != certs[min(i + 1, 3)].subject:
            raise ValueError('certificate issuer differs from parent subject')
        if i > 0:
            try:
                ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            except x509.ExtensionNotFound as exc:
                raise ValueError('CA certificate lacks BasicConstraints') from exc
            if not ca:
                raise ValueError('non-leaf certificate is not a CA')
        if not cert.not_valid_before_utc <= when <= cert.not_valid_after_utc:
            raise ValueError('certificate not valid at evidence time')
    if len(signature) != 64:
        raise ValueError('COSE ES256 signature wrong width')
    _claims(payload, context, ar, lifecycle)
    protected = b'\xa1\x01\x26'  # exact frozen {1: -7} protected header
    signed = cbor2.dumps(['Signature1', protected, b'', payload])
    try:
        certs[0].public_key().verify(
            utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'),
                                       int.from_bytes(signature[32:], 'big')),
            signed, ec.ECDSA(hashes.SHA256()))
    except Exception as exc:
        raise ValueError('invalid signed EAT payload') from exc
    if (request_abi is None) != (session_public is None):
        raise ValueError('Request and firmware session public key must be paired')
    if request_abi is not None:
        request = _bytes(request_abi, None, 'Request ABI')
        session = _bytes(session_public, 65, 'session public key')
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), session)
            values = abi_decode(REQUEST_TYPES, request)
            if abi_encode(REQUEST_TYPES, values) != request:
                raise ValueError('noncanonical Request ABI')
        except Exception as exc:
            raise ValueError('invalid Request ABI or session key') from exc
        if (values[0] not in (0, 1) or values[1] != category or values[4] != keccak(session)
                or values[8] != 1):
            raise ValueError('Request category/action/epoch or session key differs')
        computed = keccak(abi_encode(['string', 'uint256', 'address', REQUEST_TYPE],
                                    ['NO_OEM_APPLICATION_V1', 11155111,
                                     '0x' + app.hex(), values]))
        if computed != context:
            raise ValueError('Request context differs from signed EAT nonce')
    subject = keccak(public)
    member_id = keccak(abi_encode(['bytes32', 'bytes32'], [category, subject]))
    if expected_member_id is not None and member_id != _bytes(expected_member_id, 32, 'member ID'):
        raise ValueError('member ID differs from selected run')
    return Admission(context, subject, member_id, public, ar, lifecycle)
